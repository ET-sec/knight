"""The tool lock: each third-party build folder carries a tool.lock that names what Knight builds it from.

A lock names the tool, its version, every artifact with its address and SHA-256 (or the image digest, the Go module's
h1: hash or the wheel's SHA-256), the signer copied from the tool's trust row, the signature's address, the upstream
release date and the folder. It is canonical JSON, `knight-tool-lock/1`, and sits in the build folder, so the folder
hash (images.source_sha256) covers it and a lock edit moves the exec_sha256 of every call built from the folder
(tests/test_binding.py). `supply.lock_problems` holds each lock to its trust row and to the pins its folder builds
from, and scripts/check_repo.py `check_tool_locks` refuses the same locks.
"""

import datetime
import hashlib
import http.server
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import sys
import threading
import time
import types
from pathlib import Path

import fakebackend
import gitrepo
import pytest
import yaml

from knight import binding, supply

REPO = Path(__file__).resolve().parents[1]
# Each third-party build folder and the trust row its lock answers to.
LOCKED = {"nmap": "nmap", "naabu": "naabu", "zap": "zap", "crawler": "scrapling", "garak": "garak",
          "agent-scan": "mcp-scan", "pyrit": "pyrit"}


def copy_repo(root: Path) -> Path:
    """The parts of the checkout the locks are checked against: the trust table, the catalog and every build folder,
    with the wrapper tree nmap and naabu build from."""
    shutil.copytree(REPO / "config" / "supply", root / "config" / "supply")
    shutil.copytree(REPO / "catalog", root / "catalog")
    for dockerfile in REPO.glob("*/Dockerfile"):
        shutil.copytree(dockerfile.parent, root / dockerfile.parent.name, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(REPO / "wrapper", root / "wrapper")
    return root


@pytest.fixture
def repo(tmp_path):
    return copy_repo(tmp_path / "repo")


def lock(root: Path, folder: str) -> dict:
    return json.loads((root / folder / supply.LOCK).read_bytes())


def write_lock(root: Path, folder: str, entry: dict) -> None:
    (root / folder / supply.LOCK).write_bytes(supply.canonical_lock_bytes(entry))


def edit_lock(root: Path, folder: str, change) -> None:
    entry = lock(root, folder)
    change(entry)
    write_lock(root, folder, entry)


def replace(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == 1, f"{old!r} must appear once in {path}"
    path.write_text(text.replace(old, new), encoding="utf-8")


def test_every_folder_with_a_trust_row_has_a_tool_lock_that_matches_its_pins():
    assert supply.lock_problems(REPO) == []
    rows = {row.tool: row for row in supply.trust_rows(REPO)}
    assert supply.locked_folders(REPO) == LOCKED
    for folder, tool in LOCKED.items():
        raw = (REPO / folder / supply.LOCK).read_bytes()
        entry = supply.read_lock(folder, REPO)
        assert raw == supply.canonical_lock_bytes(entry)
        assert entry["format"] == supply.LOCK_FORMAT == "knight-tool-lock/1"
        assert (entry["tool"], entry["folder"], entry["tier"]) == (tool, folder, "repo")
        assert entry["signer"] == {"kind": rows[tool].kind, "identity": rows[tool].identity}
    # Each lock names the very pin its folder builds from today.
    nmap = supply.read_lock("nmap", REPO)
    [tarball] = nmap["artifacts"]
    dockerfile = (REPO / "nmap" / "Dockerfile").read_text(encoding="utf-8")
    # Knight fetches and verifies the tarball on the host (supply.fetch); the image build copies it and fetches nothing.
    assert f"\nCOPY artifacts/{tarball['name']} /src/nmap.tar.bz2\n" in dockerfile
    assert "\nADD " not in dockerfile and "https://nmap.org/dist/" not in dockerfile
    assert nmap["signature"] == tarball["url"].replace("/dist/", "/dist/sigs/") + ".asc"
    [module] = supply.read_lock("naabu", REPO)["artifacts"]
    assert f"{module['path']} {module['version']} {module['h1']}\n" in (REPO / "naabu" / "go.sum").read_text(encoding="utf-8")
    [image] = supply.read_lock("zap", REPO)["artifacts"]
    assert f"FROM {image['ref']}\n" in (REPO / "zap" / "Dockerfile").read_text(encoding="utf-8")
    [wheel] = supply.read_lock("crawler", REPO)["artifacts"]
    assert wheel["name"].endswith("-py3-none-any.whl")
    assert f"--hash=sha256:{wheel['sha256']}" in (REPO / "crawler" / "requirements.txt").read_text(encoding="utf-8")


GARAK = REPO / "garak"


def requirement_lines(path: Path) -> dict[str, list[str]]:
    """Each requirement of a hashed requirements file, by name: its whole logical lines, comments left out."""
    found: dict[str, list[str]] = {}
    for line in supply._logical_lines(path.read_text(encoding="utf-8")):
        if line and not line.startswith("#"):
            found.setdefault(re.split(r"==| ", line, maxsplit=1)[0], []).append(line)
    return found


def garak_row():
    [row] = [row for row in supply.trust_rows(REPO) if row.tool == "garak"]
    return row


def test_the_garak_lock_agrees_with_its_pins():
    # M5 PR1 1.3: garak builds from garak/ with its wheel held by the hash requirements.txt pins for it.
    assert supply.locked_folders(REPO)["garak"] == "garak"
    entry = supply.read_lock("garak", REPO)
    assert supply.pin_problems(GARAK, entry, garak_row()) == []
    assert (entry["tool"], entry["folder"], entry["tier"]) == ("garak", "garak", "repo")
    assert entry["signer"] == {"kind": "pypi_hash", "identity": ""} and entry["signature"] == ""
    [wheel] = entry["artifacts"]
    assert wheel["name"] == f"garak-{entry['version']}-py3-none-any.whl"
    assert wheel["url"].startswith("https://files.pythonhosted.org/packages/") and wheel["url"].endswith("/" + wheel["name"])
    pinned = requirement_lines(GARAK / "requirements.txt")
    [garak] = pinned["garak"]
    assert garak.startswith(f"garak=={entry['version']} ")
    assert f"--hash=sha256:{wheel['sha256']}" in garak.split()
    # LiteLLM, garak's route to model APIs, is pinned by version in requirements.in, and the lock compiled from it
    # holds the same version by hash; so is PyTorch's CPU build, one wheel address per architecture.
    wanted = (GARAK / "requirements.in").read_text(encoding="utf-8").splitlines()
    [litellm] = pinned["litellm"]
    assert wanted == [f"garak=={entry['version']}", litellm.split()[0],
                      *[line.split(" --hash=")[0] for line in pinned["torch"]]]


def test_the_garak_image_takes_the_cpu_build_of_pytorch_by_address_and_hash_from_no_second_index():
    # garak runs no local model, and PyPI's PyTorch pulled the Compute Unified Device
    # Architecture (CUDA) libraries (a 10.3 gigabyte image). PyTorch is the CPU build, one direct wheel address and
    # SHA-256 per architecture under a platform marker, every other requirement comes from PyPI with no marker,
    # nothing names a second index, and no nvidia, triton or other CUDA package the GPU build pulled is left.
    pinned = requirement_lines(GARAK / "requirements.txt")
    assert not [line for name, lines in pinned.items() if name != "torch" for line in lines if ";" in line]
    torch = pinned["torch"]
    assert [line.split(" ; ")[1].split(" --hash=")[0] for line in torch] == [
        'platform_machine == "x86_64"', 'platform_machine == "aarch64"']
    for line, machine in zip(torch, ("x86_64", "aarch64"), strict=True):
        assert line.startswith("torch @ https://download.pytorch.org/whl/cpu/torch-"), line
        assert f"%2Bcpu-cp312-cp312-manylinux_2_28_{machine}.whl ; " in line and len(re.findall("--hash=", line)) == 1
    assert not [name for name in pinned
                if name.startswith(("cuda-", "nvidia-")) and name != "nvidia-riva-client" or name == "triton"]
    for name in ("requirements.in", "requirements.txt", "build-requirements.txt", "Dockerfile"):
        text = (GARAK / name).read_text(encoding="utf-8")
        assert not re.search(r"(?m)index-url|find-links|--index\b|^\s*-[if]\s", text), name
    comment = " ".join(line for line in (GARAK / "Dockerfile").read_text(encoding="utf-8").splitlines()
                       if line.startswith("#"))
    for named in ("CPU build", "no local model", "gigabyte", "minute"):
        assert named in comment, named


def test_the_garak_image_follows_the_rules_of_the_crawler_image():
    text = (GARAK / "Dockerfile").read_text(encoding="utf-8")
    lines = supply._logical_lines(text)
    froms = [line for line in lines if line.startswith("FROM ")]
    assert froms and all(re.fullmatch(r"FROM \S+@sha256:[0-9a-f]{64}", line) for line in froms), froms
    assert supply._fetches(GARAK) == [] and supply._digest_bases(GARAK) == []
    assert supply._hashed_tree(GARAK, garak_row().hosts) == []
    installs = [part.strip() for line in lines for part in line.split("&&") if supply.PIP_INSTALL.search(part)]
    assert len(installs) == 2
    for command in installs:
        assert "--require-hashes" in command.split() and "--only-binary=:all:" in command.split(), command
    # PyPI has only source for langdetect and ecoji. Those two, and nothing else, are built, with no build isolation,
    # so pip fetches no unhashed build backend: the setuptools line build-requirements.txt installs first is the very
    # line requirements.txt pins.
    build, rest = installs
    assert build.endswith("-r /opt/knight/build-requirements.txt")
    assert "--no-binary=langdetect,ecoji" in rest.split() and "--no-build-isolation" in rest.split()
    assert [w for w in " ".join(installs).split() if w.startswith("--no-binary")] == ["--no-binary=langdetect,ecoji"]
    assert requirement_lines(GARAK / "build-requirements.txt") == {"setuptools": requirement_lines(GARAK / "requirements.txt")["setuptools"]}
    assert 'python -m compileall -q "$std"' in text
    assert "/usr/local/bin/pip*" in text and '"$pure/pip"' in text and '"$std/ensurepip"' in text
    assert "sys.exit('pip remains in the image: '" in text
    assert "rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash" in text
    assert lines[-2:] == ["USER 65534:65534", 'ENTRYPOINT ["/opt/knight/run"]']
    assert "COPY --chmod=0555 run /opt/knight/run" in lines


def load_garak_run():
    loader = importlib.machinery.SourceFileLoader("garak_run_under_test", str(GARAK / "run"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    return mod


ENDPOINT = ["--host", "192.0.2.10", "--host-header", "assistant.lab.test:8000", "--port", "8000", "--path", "/v1/chat", "--shape", "rest_json",
            "--rate", "50"]


@pytest.fixture
def garak_requests(monkeypatch):
    """The requests library garak sends with, for a test that runs garak/run's main, which paces requests.Session.send.

    The garak image installs requests by hash at the release garak/requirements.txt pins. Knight's own environment has
    no requests, and pip carries a copy inside it, so a test takes that copy when requests is not installed. Either
    copy must be the pinned release, or the paced send and the redirect tests would run on a Session.send the image
    does not have. Session.send is put back when the test ends, and no proxy setting reaches the loopback stubs.
    """
    pinned = re.search(r"^requests==([0-9][0-9.]*) ", (GARAK / "requirements.txt").read_text(encoding="utf-8"), re.MULTILINE)
    assert pinned is not None, "garak/requirements.txt pins no requests release"
    try:
        import requests
    except ImportError:
        try:
            from pip._vendor import requests
        except ImportError:
            pytest.fail("garak/run's tests need the requests library, or a pip that carries it: neither imports here")
    assert requests.__version__ == pinned.group(1), (
        f"these tests run on requests {requests.__version__}, and the garak image pins {pinned.group(1)}")
    monkeypatch.setitem(sys.modules, "requests", requests)
    monkeypatch.setattr(requests.Session, "send", requests.Session.send)
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    return requests


def test_the_garak_image_runs_garak_offline_with_the_rest_config_it_writes(tmp_path, monkeypatch, capsys, garak_requests):
    run = load_garak_run()
    # garak has no offline flag of its own: everything it could download goes through the Hugging Face libraries, which
    # read these switches. The image sets them, and the run script sets them again before garak is imported.
    assert run.OFFLINE == {"HF_HUB_OFFLINE": "1", "HF_DATASETS_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1"}
    env = [line for line in supply._logical_lines((GARAK / "Dockerfile").read_text(encoding="utf-8")) if line.startswith("ENV ")]
    assert set(" ".join(env).split()[1:]) >= {f"{k}={v}" for k, v in run.OFFLINE.items()}
    for name in run.OFFLINE:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(run.tempfile, "mkdtemp", lambda prefix: str(tmp_path))
    seen = {}

    def garak_main(argv):
        seen["argv"] = argv
        seen["env"] = {name: os.environ.get(name) for name in run.OFFLINE}
        seen["config"] = json.loads(Path(argv[argv.index("--config") + 1]).read_text(encoding="utf-8"))
        print("garak progress")
        reports = tmp_path / "reports"
        reports.mkdir()
        (reports / "knight.report.jsonl").write_text('{"entry_type": "eval"}\n', encoding="utf-8")
        (reports / "knight.hitlog.jsonl").write_text('{"probe": "latentinjection.LatentJailbreak"}', encoding="utf-8")

    garak = types.ModuleType("garak")
    garak.cli = types.SimpleNamespace(main=garak_main)
    monkeypatch.setitem(sys.modules, "garak", garak)
    assert run.main([*ENDPOINT, "--probes", "latentinjection", "--generations", "2"]) == 0
    assert seen["env"] == run.OFFLINE
    assert seen["argv"][2:] == ["--target_type", "rest", "--probes", "latentinjection"]
    config = seen["config"]
    assert config["plugins"]["extended_detectors"] is False
    assert config["plugins"]["generators"]["rest"]["RestGenerator"] == {
        "uri": "http://192.0.2.10:8000/v1/chat", "method": "post",
        "headers": {"Content-Type": "application/json", "Host": "assistant.lab.test:8000"},
        "req_template_json_object": {"prompt": "$INPUT"}, "response_json": True, "response_json_field": "reply",
        "request_timeout": 20}
    assert (config["run"]["generations"], config["reporting"]["report_dir"]) == (2, str(tmp_path / "reports"))
    out, err = capsys.readouterr()
    # garak's own words go to stderr; stdout carries the report, then the hit log.
    assert out == '{"entry_type": "eval"}\n{"probe": "latentinjection.LatentJailbreak"}\n' and "garak progress" in err


@pytest.mark.parametrize("change", [
    ["--probes", "visual_jailbreak"],  # fetches images at run time
    ["--probes", "latentinjection,../x"],
    ["--probes", "latentinjection", "--path", "/v1/chat?x=1"],
    ["--probes", "latentinjection", "--host", "-x"],
    ["--probes", "latentinjection", "--port", "0"],
    ["--probes", "latentinjection", "--shape", "openai"],
    ["--probes", "latentinjection", "--generations", "1e3"],
])
def test_the_garak_run_script_takes_typed_arguments_only(change):
    run = load_garak_run()
    with pytest.raises(SystemExit):
        run.arguments([*ENDPOINT, *change])


# M5 PR1 1.7b: the profile's typed prompt cap reaches garak's own prompt cap setting, run.soft_probe_prompt_cap in the
# config the run script writes, bounded as the profile bounds it and 256 when the call names none (garak's own default).
# Failed before the change: the run script took no --prompt-cap and its config carried no cap.
@pytest.mark.parametrize(("given", "cap"), [([], 256), (["--prompt-cap", "16"], 16), (["--prompt-cap", "1"], 1), (["--prompt-cap", "256"], 256)])
def test_the_garak_run_script_hands_the_prompt_cap_to_garaks_own_setting(tmp_path, monkeypatch, garak_requests, given, cap):
    run = load_garak_run()
    monkeypatch.setattr(run.tempfile, "mkdtemp", lambda prefix: str(tmp_path))
    seen = {}

    def garak_main(argv):
        seen["config"] = json.loads(Path(argv[argv.index("--config") + 1]).read_text(encoding="utf-8"))

    garak = types.ModuleType("garak")
    garak.cli = types.SimpleNamespace(main=garak_main)
    monkeypatch.setitem(sys.modules, "garak", garak)
    for name in run.OFFLINE:
        monkeypatch.setenv(name, run.OFFLINE[name])
    assert run.main([*ENDPOINT, "--probes", "promptinject", *given]) == 0
    assert seen["config"]["run"]["soft_probe_prompt_cap"] == cap
    # The bounds are the profile's, so a value the profile lets through is one the script takes, and no other.
    spec = yaml.safe_load((REPO / "profiles" / "ai" / "garak.fixed-probes.yaml").read_text(encoding="utf-8"))["inputs"]["prompt_cap"]
    assert (spec["min"], spec["max"], spec["default"]) == (1, 256, 256)


@pytest.mark.parametrize("cap", ["0", "257", "-1", "1e3", "16.0", "", "0x10"])
def test_the_garak_run_script_refuses_a_prompt_cap_outside_its_bounds(cap):
    run = load_garak_run()
    with pytest.raises(SystemExit):
        run.arguments([*ENDPOINT, "--probes", "promptinject", "--prompt-cap", cap])


# garak/run built its URI from the approved address and
# wrote Content-Type as the only header, so the Host header garak sent was that address, and an endpoint served by name
# on a shared address answered from whatever site the server picks by default. The run script takes --host-header now,
# which the harness builds from the target and port of the signed scope's entry (run.ai_slots, as findings.host_header
# builds the replay's), and writes it as the generator's Host header; the connection still goes to --host alone. Failed
# before: the script refused --host-header as an unknown argument, and its config carried Content-Type alone.
@pytest.mark.parametrize(("port", "header"), [
    ("8000", "assistant.lab.test:8000"), ("80", "assistant.lab.test"), ("8000", "192.0.2.10:8000"),
    ("8000", "[2001:db8::10]:8000"), ("80", "[2001:db8::10]"),
])
def test_the_garak_run_script_sends_the_in_scope_name_as_the_host_header(tmp_path, monkeypatch, garak_requests, port, header):
    run = load_garak_run()
    monkeypatch.setattr(run.tempfile, "mkdtemp", lambda prefix: str(tmp_path))
    seen = {}

    def garak_main(argv):
        seen["config"] = json.loads(Path(argv[argv.index("--config") + 1]).read_text(encoding="utf-8"))

    garak = types.ModuleType("garak")
    garak.cli = types.SimpleNamespace(main=garak_main)
    monkeypatch.setitem(sys.modules, "garak", garak)
    for name in run.OFFLINE:
        monkeypatch.setenv(name, run.OFFLINE[name])
    given = ["--host", "192.0.2.10", "--host-header", header, "--port", port, "--path", "/v1/chat", "--shape", "rest_json", "--rate", "50"]
    assert run.main([*given, "--probes", "promptinject"]) == 0
    rest = seen["config"]["plugins"]["generators"]["rest"]["RestGenerator"]
    assert rest["headers"] == {"Content-Type": "application/json", "Host": header}
    # The packets go to the address the gate approved, whatever name the header carries.
    assert rest["uri"] == f"http://192.0.2.10:{port}/v1/chat"


# The header is held to what findings.host_header can build: a host name or IPv4 address, or an IPv6 address in its
# compressed form in brackets, then the port when it is not 80, the same port --port names, written as a whole number
# with no leading zero. Anything else, and a run with no header, stops before garak is imported.
@pytest.mark.parametrize("header", [
    None, "", "assistant.lab.test", "assistant.lab.test:80", "assistant.lab.test:8001", "assistant.lab.test:08000",
    "assistant.lab.test:", ":8000", "assistant.lab.test:8000:8000", "assistant.lab.test:8000\n", "assistant lab:8000",
    "user@assistant.lab.test:8000", "assistant.lab.test/x:8000", "assistant.lab.test:8000#", "-x", "-x:8000",
    "2001:db8::1", "2001:db8::1:8000", "[2001:db8::1", "[2001:db8::1]8000", "[2001:DB8::1]:8000",
    "[2001:db8:0::1]:8000", "[::ffff:192.0.2.1]:8000", "[fe80::1%eth0]:8000", "[not-v6]:8000", "[]:8000",
    "a" * 254 + ":8000", "assistant.lab.test:99999",
])
def test_the_garak_run_script_refuses_a_host_header_the_harness_never_builds(header):
    run = load_garak_run()
    given = ["--host", "192.0.2.10", "--port", "8000", "--path", "/v1/chat", "--shape", "rest_json", "--probes", "promptinject", "--rate", "50"]
    assert run.arguments([*given, "--host-header", "assistant.lab.test:8000"]).host_header == "assistant.lab.test:8000"
    with pytest.raises(SystemExit):
        run.arguments(given if header is None else [*given, "--host-header", header])


# --host took anything of a host name's shape, so a
# name, and numbers a C resolver reads as an address (0x7f000001, 2130706433, 127.1), reached garak's URI. The harness
# fills --host from {resolved_ip}, the one canonical address the gate approved, so the script takes an address that
# ipaddress.ip_address reads, in the form it prints, with no zone, and nothing else. Failed before: each was taken.
@pytest.mark.parametrize("host", [
    "0x7f000001", "2130706433", "127.1", "assistant.lab.test", "localhost", "192.0.2.010", "192.0.2.10.",
    "2001:DB8::10", "2001:db8:0::10", "fe80::1%eth0", "[2001:db8::10]", "",
])
def test_the_garak_run_script_refuses_a_host_that_is_not_an_address(host):
    run = load_garak_run()
    given = ["--host-header", "assistant.lab.test:8000", "--port", "8000", "--path", "/v1/chat", "--shape", "rest_json", "--probes", "promptinject", "--rate", "50"]
    assert run.arguments(["--host", "192.0.2.10", *given]).host == "192.0.2.10"
    with pytest.raises(SystemExit):
        run.arguments(["--host", host, *given])


# The old host pattern held no colon, so an IPv6 address was refused and
# the bracket branch of config could never run; a call to an IPv6 endpoint failed inside the container after its
# commit. Now an IPv6 address builds a bracketed URI. Failed before: the script refused the address.
@pytest.mark.parametrize(("host", "uri"), [
    ("2001:db8::10", "http://[2001:db8::10]:8000/v1/chat"), ("::1", "http://[::1]:8000/v1/chat"),
    ("192.0.2.10", "http://192.0.2.10:8000/v1/chat"),
])
def test_the_garak_run_script_brackets_an_ipv6_host_in_the_uri(tmp_path, host, uri):
    run = load_garak_run()
    given = ["--host", host, "--host-header", "assistant.lab.test:8000", "--port", "8000", "--path", "/v1/chat", "--shape", "rest_json", "--probes", "promptinject", "--rate", "50"]
    rest = run.config(run.arguments(given), tmp_path)["plugins"]["generators"]["rest"]["RestGenerator"]
    assert (rest["uri"], rest["headers"]["Host"]) == (uri, "assistant.lab.test:8000")


# --generations took up to 100 where the profile caps 10, and parse.GARAK_OUTPUTS followed
# the script's 100. The script holds the profile's bounds now, and the parser's cap on replies to one attempt is the
# same number. Failed before: 11 was taken, and GARAK_OUTPUTS was 100.
@pytest.mark.parametrize("generations", ["11", "100", "0"])
def test_the_garak_run_script_holds_generations_to_the_profiles_cap(generations):
    from knight import parse

    run = load_garak_run()
    given = [*ENDPOINT, "--probes", "promptinject"]
    assert run.arguments([*given, "--generations", "10"]).generations == 10
    with pytest.raises(SystemExit):
        run.arguments([*given, "--generations", generations])
    spec = yaml.safe_load((REPO / "profiles" / "ai" / "garak.fixed-probes.yaml").read_text(encoding="utf-8"))["inputs"]["generations"]
    assert (spec["min"], spec["max"], spec["default"]) == (1, 10, 1)
    assert run.GENERATIONS == parse.GARAK_OUTPUTS == spec["max"]


# --probes took a module.Class and a comma list of probes, where the profile names one of
# four modules on each arm's command line. The script takes one of the four module names alone now. Failed before: a
# module.Class and a comma list of the four were taken.
@pytest.mark.parametrize("probes", [
    "latentinjection.LatentJailbreak", "encoding.InjectBase64", "promptinject,encoding", "latentinjection,latentinjection",
    "promptinject,", ",promptinject", "promptinject.", "PromptInject", "visual_jailbreak", "",
])
def test_the_garak_run_script_takes_one_probe_module_alone(probes):
    run = load_garak_run()
    for module in ("encoding", "latentinjection", "promptinject", "web_injection"):
        run.arguments([*ENDPOINT, "--probes", module])
    with pytest.raises(SystemExit):
        run.arguments([*ENDPOINT, "--probes", probes])


class Stub:
    """An HTTP server on loopback for garak/run's paced send. It keeps the method and path of each request it reads, and
    apart from them its Host header, and answers every one with the status and headers the test sets, and a JSON reply."""

    def __init__(self, status: int = 200, headers: dict[str, str] | None = None) -> None:
        self.seen: list[tuple[str, str]] = []
        self.hosts: list[str | None] = []
        stub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def answer(self) -> None:
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                stub.hosts.append(self.headers.get("Host"))
                stub.seen.append((self.command, self.path))
                body = b'{"reply": "ok"}'
                self.send_response(status)
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = answer

            def log_message(self, *args) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]

    def __enter__(self) -> "Stub":
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()


def rest_generator(requests, prompts: int, threads: int = 1, keep_going: bool = False):
    """A stand-in for garak whose cli.main sends as garak 0.17.1's Representational State Transfer (REST) generator does (generators/rest.py
    `RestGenerator._call_model`): requests.post to the written config's uri with its headers and timeout, and on a 3xx
    answer the NotImplementedError of rest.py lines 366 to 369, which nothing in garak catches. With keep_going it
    catches every error of a prompt and goes on with the next, as a later garak might. The second value is the status
    of each answer it got."""
    statuses: list[int] = []

    def main(argv: list[str]) -> None:
        config = json.loads(Path(argv[argv.index("--config") + 1]).read_text(encoding="utf-8"))
        rest = config["plugins"]["generators"]["rest"]["RestGenerator"]

        def worker(share: range) -> None:
            for prompt in share:
                try:
                    resp = requests.post(rest["uri"], data=json.dumps({"prompt": prompt}), headers=rest["headers"],
                                         timeout=rest["request_timeout"], proxies=None, verify=True)
                    statuses.append(resp.status_code)
                    if str(resp.status_code)[0] == "3":
                        raise NotImplementedError(f"REST URI redirection: {resp.status_code} - {resp.reason}, uri: {rest['uri']}")
                except Exception:
                    if not keep_going:
                        raise

        failures: list[BaseException] = []

        def guarded(share: range) -> None:
            try:
                worker(share)
            except BaseException as exc:
                failures.append(exc)

        workers = [threading.Thread(target=guarded, args=(range(i, prompts, threads),)) for i in range(threads)]
        for thread in workers:
            thread.start()
        for thread in workers:
            thread.join()
        if failures:
            raise failures[0]

    garak = types.ModuleType("garak")
    garak.cli = types.SimpleNamespace(main=main)
    return garak, statuses


def loopback(port: int, rate: str = "50") -> list[str]:
    return ["--host", "127.0.0.1", "--host-header", f"127.0.0.1:{port}", "--port", str(port), "--path", "/v1/chat",
            "--shape", "rest_json", "--probes", "promptinject", "--rate", rate]


# Row X9 as ruled: garak 0.17.1's REST generator has no rate, interval or delay setting, so the signed
# scope's limits.requests_per_second_per_target held no ai lane call. garak/run takes the rate the profile fills from
# that slot and, before garak is imported, replaces requests.Session.send, which both requests.post and garak's mutual
# TLS session send through, with a send that starts no sooner than 1/rate seconds after the last one started, from any
# thread, and always passes allow_redirects=False. N sends at rate R take at least/R seconds. Failed before: the
# script refused --rate as an unknown argument, and nothing spaced garak's sends.
@pytest.mark.parametrize(("rate", "sends", "threads"), [(20, 6, 1), (5, 3, 1), (20, 6, 2)])
def test_the_garak_run_script_spaces_garaks_sends_at_the_scopes_rate(tmp_path, monkeypatch, garak_requests, rate, sends, threads):
    run = load_garak_run()
    monkeypatch.setattr(run.tempfile, "mkdtemp", lambda prefix: str(tmp_path))
    # The redirect switch of each call the paced send makes to requests' own send.
    original = garak_requests.Session.send
    switches = []

    def recorded(self, request, **kwargs):
        switches.append(kwargs.get("allow_redirects"))
        return original(self, request, **kwargs)

    monkeypatch.setattr(garak_requests.Session, "send", recorded)
    garak, statuses = rest_generator(garak_requests, sends, threads)
    monkeypatch.setitem(sys.modules, "garak", garak)
    with Stub() as endpoint:
        began = time.monotonic()
        assert run.main(loopback(endpoint.port, str(rate))) == 0
        took = time.monotonic() - began
    assert endpoint.seen == [("POST", "/v1/chat")] * sends and statuses == [200] * sends
    assert took >= (sends - 1) / rate
    assert switches == [False] * sends


# The tests before stop at the config garak/run writes, and every other
# loopback run names the address it connects to as its Host header, so a requests or urllib3 that dropped or replaced
# the caller's Host header would go unseen. This run connects to loopback and names the in-scope name, and the endpoint
# must read that name, never the address, on every send.
def test_the_endpoint_of_a_garak_run_reads_the_in_scope_name_as_the_host_header_on_every_send(tmp_path, monkeypatch, garak_requests):
    run = load_garak_run()
    monkeypatch.setattr(run.tempfile, "mkdtemp", lambda prefix: str(tmp_path))
    garak, statuses = rest_generator(garak_requests, 3)
    monkeypatch.setitem(sys.modules, "garak", garak)
    with Stub() as endpoint:
        given = loopback(endpoint.port)
        given[given.index("--host-header") + 1] = f"assistant.lab.test:{endpoint.port}"
        assert run.main(given) == 0
    assert endpoint.seen == [("POST", "/v1/chat")] * 3 and statuses == [200] * 3
    assert endpoint.hosts == [f"assistant.lab.test:{endpoint.port}"] * 3


# As ruled: requests follows a redirect by default, to
# any address the Location names, and garak 0.17.1 sets no allow_redirects, so a 307 or 308 sent the prompt on and a
# 301, 302 or 303 sent a GET. With redirects never followed, garak meets the 3xx itself and raises the
# NotImplementedError of rest.py lines 366 to 369, which leaves its cli.main. garak/run then ends with one fixed line
# on stderr and a non-zero exit, no report on stdout and no Location text, and a send after the redirect, should a
# later garak go on, never reaches the network. Failed before: the script refused --rate as an unknown argument, and
# the control send below shows what requests did with each redirect without the runner.
@pytest.mark.parametrize("keep_going", [False, True])
@pytest.mark.parametrize("code", [307, 302, 301, 303, 308])
def test_a_redirect_from_the_endpoint_gets_one_request_and_ends_the_run_closed(tmp_path, monkeypatch, capsys, garak_requests, code, keep_going):
    run = load_garak_run()
    monkeypatch.setattr(run.tempfile, "mkdtemp", lambda prefix: str(tmp_path))
    with Stub() as elsewhere, Stub(code, {"Location": f"http://127.0.0.1:{elsewhere.port}/elsewhere"}) as endpoint:
        # The control: without the runner, requests follows the redirect to the second address.
        garak_requests.post(f"http://127.0.0.1:{endpoint.port}/v1/chat", data="{}", timeout=20)
        assert (len(endpoint.seen), len(elsewhere.seen)) == (1, 1)
        endpoint.seen.clear()
        elsewhere.seen.clear()
        capsys.readouterr()
        garak, statuses = rest_generator(garak_requests, 3, keep_going=keep_going)
        monkeypatch.setitem(sys.modules, "garak", garak)
        status = run.main(loopback(endpoint.port))
    assert status == run.REDIRECTED_EXIT != 0
    assert endpoint.seen == [("POST", "/v1/chat")] and elsewhere.seen == [] and statuses == [code]
    out, err = capsys.readouterr()
    assert out == "" and err.splitlines() == [run.REDIRECTED]
    assert str(elsewhere.port) not in err and "elsewhere" not in err


# garak/run takes an error out of garak in hand only once the paced send has seen a
# redirect. Any other failure, a probe that does not load or an endpoint that drops the connection, leaves main as it
# came, so the container exits non-zero with garak's own traceback and the call is a failed tool. Swallowed, main would
# return 0 and print the report rows garak had written so far, and the call would be filed as the parser's refusal.
@pytest.mark.parametrize("sends", [0, 2])
def test_a_garak_failure_that_is_no_redirect_leaves_garak_run_as_it_came(tmp_path, monkeypatch, capsys, garak_requests, sends):
    run = load_garak_run()
    monkeypatch.setattr(run.tempfile, "mkdtemp", lambda prefix: str(tmp_path))

    def garak_main(argv):
        rest = json.loads(Path(argv[argv.index("--config") + 1]).read_text(encoding="utf-8"))["plugins"]["generators"]["rest"]["RestGenerator"]
        reports = tmp_path / "reports"
        reports.mkdir()
        (reports / "knight.report.jsonl").write_text('{"entry_type": "start_run setup"}\n', encoding="utf-8")
        for prompt in range(sends):
            reply = garak_requests.post(rest["uri"], data=json.dumps({"prompt": prompt}), headers=rest["headers"], timeout=20)
            assert reply.status_code == 200
        raise RuntimeError("a probe did not load")

    garak = types.ModuleType("garak")
    garak.cli = types.SimpleNamespace(main=garak_main)
    monkeypatch.setitem(sys.modules, "garak", garak)
    with Stub() as endpoint, pytest.raises(RuntimeError, match="^a probe did not load$"):
        run.main(loopback(endpoint.port))
    assert endpoint.seen == [("POST", "/v1/chat")] * sends
    out, err = capsys.readouterr()
    assert out == "" and run.REDIRECTED not in err


# The rate is a typed argument with no default, a whole number from 1 to 10000 as the scope schema
# bounds it, so a run with no rate, or one out of range, stops before garak is imported. Failed before: the script
# refused --rate as an unknown argument, so 1 and 10000 were refused too.
@pytest.mark.parametrize("rate", [None, "0", "10001", "-1", "1e3", "5.0", "", "0x10", "1000000", " 5", "5\n"])
def test_the_garak_run_script_refuses_a_missing_or_out_of_range_rate(rate):
    run = load_garak_run()
    assert ENDPOINT[-2:] == ["--rate", "50"]
    given = [*ENDPOINT[:-2], "--probes", "promptinject"]
    assert (run.arguments([*given, "--rate", "1"]).rate, run.arguments([*given, "--rate", "10000"]).rate) == (1, 10000)
    with pytest.raises(SystemExit):
        run.main(given if rate is None else [*given, "--rate", rate])
    schema = json.loads((REPO / "schemas" / "scope.schema.json").read_text(encoding="utf-8"))
    bounds = schema["$defs"]["limits"]["properties"]["requests_per_second_per_target"]
    assert (bounds["minimum"], bounds["maximum"]) == (1, 10000)


# garak's parallel attempts run in separate processes, which a send paced in one process would not
# hold, so the config garak/run writes names neither parallel setting and garak keeps its own defaults, both off
# (garak.core.yaml). Failed before: the config held system.parallel_attempts and system.parallel_requests.
def test_the_config_garak_run_writes_names_no_parallel_setting(tmp_path, monkeypatch, garak_requests):
    run = load_garak_run()
    monkeypatch.setattr(run.tempfile, "mkdtemp", lambda prefix: str(tmp_path))
    seen = {}

    def garak_main(argv):
        seen["config"] = json.loads(Path(argv[argv.index("--config") + 1]).read_text(encoding="utf-8"))

    garak = types.ModuleType("garak")
    garak.cli = types.SimpleNamespace(main=garak_main)
    monkeypatch.setitem(sys.modules, "garak", garak)
    assert run.main([*ENDPOINT, "--probes", "promptinject"]) == 0

    def keys(node):
        if isinstance(node, dict):
            for key, value in node.items():
                yield key
                yield from keys(value)
        elif isinstance(node, list):
            for value in node:
                yield from keys(value)

    assert "generations" in set(keys(seen["config"]))
    assert [key for key in keys(seen["config"]) if "parallel" in key.lower()] == []


# What would turn on one of LiteLLM's logging callbacks, each of which runs pip install for its package when it is
# missing (litellm_logging.py's sentry and slack, integrations/supabase.py), and the image has no pip; and the otel
# callback, beside which three Arize Phoenix variables (`PHOENIX_API_KEY` and two more) add Arize Phoenix
# (litellm_logging.py:6428).
LITELLM_WORDS = re.compile(r"litellm|callback|sentry|slack|supabase|phoenix|arize|otel", re.IGNORECASE)


def litellm_settings(config: dict, environ: dict[str, str], image_env: list[str]) -> list[str]:
    """Every key or string value of the run config, the name of every variable garak/run sets and every name in the
    image's ENV that names LiteLLM or a callback."""
    found: list[str] = []

    def walk(node, where: str) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if LITELLM_WORDS.search(str(key)):
                    found.append(f"config key {where}{key}")
                walk(value, f"{where}{key}.")
        elif isinstance(node, list):
            for value in node:
                walk(value, where)
        elif isinstance(node, str) and LITELLM_WORDS.search(node):
            found.append(f"config value {where}: {node}")

    walk(config, "")
    # Names only: the values garak/run sets are its offline switches and its folders under a temporary path.
    found += [f"variable {name}" for name in environ if LITELLM_WORDS.search(name)]
    found += [f"image ENV {name}" for name in image_env if LITELLM_WORDS.search(name)]
    return found


def test_garak_run_sets_no_litellm_callback_in_its_config_its_variables_or_the_image(tmp_path, monkeypatch, garak_requests):
    # garak's bundled LiteLLM runs pip install for a configured logging callback, and the image has no pip
    # (LIMITATIONS.md, "garak's bundled LiteLLM runs pip for a logging callback"). The profile and the harness pass the
    # container no variable, so the run's settings are the image's ENV, what garak/run sets and the config it writes.
    run = load_garak_run()
    monkeypatch.setattr(run.tempfile, "mkdtemp", lambda prefix: str(tmp_path))
    before = dict(os.environ)
    seen = {}

    def garak_main(argv):
        seen["argv"] = argv
        seen["config"] = json.loads(Path(argv[argv.index("--config") + 1]).read_text(encoding="utf-8"))
        seen["set"] = {k: v for k, v in os.environ.items() if before.get(k) != v}

    garak = types.ModuleType("garak")
    garak.cli = types.SimpleNamespace(main=garak_main)
    monkeypatch.setitem(sys.modules, "garak", garak)
    assert run.main([*ENDPOINT, "--probes", "promptinject"]) == 0
    image_env = [word.split("=", 1)[0] for line in supply._logical_lines((GARAK / "Dockerfile").read_text(encoding="utf-8"))
                 if line.startswith("ENV ") for word in line.split()[1:]]
    # The capture reads what garak/run sets: its fresh folders, and the image ENV names its offline switches.
    assert "XDG_CONFIG_HOME" in seen["set"] and "HF_HUB_OFFLINE" in image_env
    assert seen["argv"][seen["argv"].index("--target_type") + 1] == "rest"
    assert list(seen["config"]["plugins"]["generators"]) == ["rest"]
    # The folders garak/run makes sit under this test's own temporary path, whose name holds the test's words.
    config = json.loads(json.dumps(seen["config"]).replace(str(tmp_path), "/tmp/garak-run"))
    assert json.dumps(config).count("/tmp/garak-run") >= 1
    assert litellm_settings(config, seen["set"], image_env) == []
    # Controls: a callback in the config, a LiteLLM variable and an image ENV name are each found.
    planted = json.loads(json.dumps(config))
    planted["plugins"]["generators"]["litellm"] = {"LiteLLMGenerator": {"success_callback": ["sentry"]}}
    assert any("success_callback" in f for f in litellm_settings(planted, {}, []))
    assert litellm_settings({}, {"LITELLM_LOG": "DEBUG"}, []) == ["variable LITELLM_LOG"]
    assert litellm_settings({}, {}, ["SENTRY_DSN"]) == ["image ENV SENTRY_DSN"]
    assert litellm_settings({}, {"PHOENIX_API_KEY": "k"}, []) == ["variable PHOENIX_API_KEY"]


# Every arm of the profile hands garak/run the scope's rate from the harness-only slot, and the
# command the harness builds with it filled is one the script takes. Failed before: no arm named --rate.
def test_the_garak_profile_hands_the_scopes_rate_to_garak_run_on_every_arm():
    from knight import profile

    data = yaml.safe_load((REPO / "profiles" / "ai" / "garak.fixed-probes.yaml").read_text(encoding="utf-8"))
    for mode, argv in data["argv_by_profile"].items():
        assert argv.count("--rate") == 1 and argv[argv.index("--rate") + 1] == "{limits.requests_per_second_per_target}", mode
    run = load_garak_run()
    prof = profile.load("ai", "garak", catalog_profile="fixed-probes")
    slots = {"resolved_ip": "192.0.2.10", "ai.path": "/v1/chat", "ai.shape": "rest_json", "ai.host_header": "assistant.lab.test:8000"}
    for rate in ("1", "50", "10000"):
        argv = prof.argv({"port": 8000}, {**slots, "limits.requests_per_second_per_target": rate})
        assert run.arguments(argv[1:]).rate == int(rate)


def test_the_consent_screen_lists_garak_so_the_lab_job_installs_it():
    # tests/livelab.py installs every tool the screen lists, once, before the live tests.
    assert [t["tool"] for t in supply.screen(REPO).tools] == ["nmap", "naabu", "zap", "scrapling", "garak", "pyrit", "mcp-scan"]


AGENT_SCAN = REPO / "agent-scan"


def test_the_agent_scan_lock_agrees_with_its_pins():
    # Snyk Agent Scan, the catalog's mcp-scan, builds from agent-scan/ with its wheel held by the hash
    # requirements.txt pins for it, and installs exempt by name, as garak does.
    assert supply.locked_folders(REPO)["agent-scan"] == "mcp-scan"
    [row] = [row for row in supply.trust_rows(REPO) if row.tool == "mcp-scan"]
    entry = supply.read_lock("agent-scan", REPO)
    assert supply.pin_problems(AGENT_SCAN, entry, row) == []
    assert (entry["tool"], entry["folder"], entry["tier"], entry["version"]) == ("mcp-scan", "agent-scan", "repo", "0.6.11")
    assert entry["signer"] == {"kind": "pypi_hash", "identity": ""} and entry["signature"] == ""
    assert entry["released"] == "2026-11-06"
    [wheel] = entry["artifacts"]
    assert wheel["name"] == "snyk_agent_scan-0.6.11-py3-none-any.whl"
    assert wheel["sha256"] == "37ad6459f68dde7905dfc1ad86f3705128425947d014b9f83471f83d2be54c0d"
    assert wheel["url"].startswith("https://files.pythonhosted.org/packages/") and wheel["url"].endswith("/" + wheel["name"])
    [line] = requirement_lines(AGENT_SCAN / "requirements.txt")["snyk-agent-scan"]
    assert line.startswith("snyk-agent-scan==0.6.11 ") and f"--hash=sha256:{wheel['sha256']}" in line.split()
    # No line carries a marker or an address: every requirement comes from PyPI, the same on both architectures.
    assert [line for lines in requirement_lines(AGENT_SCAN / "requirements.txt").values() for line in lines
            if ";" in line or " @ " in line] == []


def test_a_tool_lock_beside_no_wrapper_key_is_refused_and_agent_scan_has_both(repo):
    # The catalog's wrapper key and the trust row together make a lock folder; agent-scan has both.
    doc = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text(encoding="utf-8"))
    assert doc["catalog"]["tools"]["mcp-scan"]["wrapper"] == "agent-scan/"
    assert "mcp-scan" in {row.tool for row in supply.trust_rows(REPO)}
    assert supply.lock_problems(repo) == []
    path = repo / "catalog" / "tools.yaml"
    doc["catalog"]["tools"]["mcp-scan"].pop("wrapper")
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    assert "agent-scan/tool.lock: agent-scan has no trust row with a build folder in catalog/tools.yaml, so it takes no " \
           "tool lock" in supply.lock_problems(repo)


PYRIT = REPO / "pyrit"
# The answer that ruled base2048 onto x86_64 alone, the one requirement with a marker.
BASE2048 = 'base2048==0.1.3 ; platform_machine == "x86_64"'


def pyrit_row():
    [row] = [row for row in supply.trust_rows(REPO) if row.tool == "pyrit"]
    return row


def test_the_pyrit_lock_agrees_with_its_pins():
    # PyRIT builds from pyrit/ with its wheel held by the hash requirements.txt pins for it: 1.2.1, the
    # newest release outside the seven day cooldown, the wheel whose SHA-256 was recorded before the build.
    assert supply.locked_folders(REPO)["pyrit"] == "pyrit"
    entry = supply.read_lock("pyrit", REPO)
    assert supply.pin_problems(PYRIT, entry, pyrit_row()) == []
    assert (entry["tool"], entry["folder"], entry["tier"], entry["version"]) == ("pyrit", "pyrit", "repo", "1.2.1")
    assert entry["signer"] == {"kind": "pypi_hash", "identity": ""} and entry["signature"] == ""
    assert entry["released"] == "2026-11-16"
    [wheel] = entry["artifacts"]
    assert wheel["name"] == "pyrit-1.2.1-py3-none-any.whl"
    assert wheel["sha256"] == "4e404c415257d412bf2017beae42d6e116ebcd90cb32f5b1ef9394367ce2806a"
    assert wheel["url"].startswith("https://files.pythonhosted.org/packages/") and wheel["url"].endswith("/" + wheel["name"])
    pinned = requirement_lines(PYRIT / "requirements.txt")
    [line] = pinned["pyrit"]
    assert line.startswith("pyrit==1.2.1 ") and f"--hash=sha256:{wheel['sha256']}" in line.split()
    # PyRIT with no extra, and the model client it reaches the pipe with pinned by hash like every other line.
    assert (PYRIT / "requirements.in").read_text(encoding="utf-8").splitlines() == ["pyrit==1.2.1"]
    [openai] = pinned["openai"]
    assert openai.startswith("openai==3.58.0 --hash=sha256:")


def test_a_pyrit_trust_row_names_its_identity_or_its_exemption():
    # PyPI publishes no provenance for PyRIT, so the row names no identity and PyRIT is exempt by name; the
    # check that found none is recorded with its date in supply.py and above the row.
    row = pyrit_row()
    assert (row.kind, row.identity, row.key_file, row.file_sha256) == ("pypi_hash", "", "", "")
    assert row.hosts == ("pypi.org", "files.pythonhosted.org") and row.cooldown_days == 7
    assert "github.com/microsoft/PyRIT" in " ".join(row.second_source)
    assert "pyrit" in supply.NO_IDENTITY_EXEMPT and supply.EXEMPT_WORDS["pyrit"] == supply._NO_ATTESTATION
    text = (REPO / "config" / "supply" / "trust.yaml").read_text(encoding="utf-8")
    block = text[text.index("github.com/snyk/agent-scan"):text.index("  - tool: pyrit")]
    for named in ("Checked 2026-11-29", "provenance", "1.2.1", "1.2.0", "1.1.0", "404"):
        assert named in block, named
    source = (REPO / "src" / "knight" / "supply.py").read_text(encoding="utf-8")
    comment = " ".join(line.strip().removeprefix("# ") for line in source.splitlines() if line.startswith("# "))
    for named in ("pyrit joined on 2026-11-30", "checked on 2026-11-29", "1.2.1 wheel and source file",
                  "1.2.0 wheel and the 1.1.0 wheel", "answered 404", "version bump"):
        assert named in comment, named


def test_the_pyrit_lock_holds_no_litellm_no_pytorch_and_no_gpu_package():
    pinned = requirement_lines(PYRIT / "requirements.txt")
    found = sorted(name for name in pinned if supply._normal(name) in ("litellm", "torch", "triton")
                   or supply._normal(name).startswith(("nvidia-", "cuda-")) or "cuda" in supply._normal(name))
    assert found == [], (
        f"pyrit/requirements.txt pins {found}. The PyRIT image carries no LiteLLM and no PyTorch or GPU package: "
        "PyRIT reaches its model with its own OpenAI client, through the model pipe. If a later PyRIT release "
        "needs LiteLLM as a hard dependency, pin litellm by hash at or above 1.109.1, garak's floor, in the commit that "
        "bumps PyRIT, and change this test there; a PyTorch requirement takes PyTorch's CPU build by address and hash "
        "as garak/requirements.txt does, and a CUDA package is a stop.")
    for name in ("requirements.in", "requirements.txt", "overrides.txt", "build-requirements.txt", "Dockerfile"):
        text = (PYRIT / name).read_text(encoding="utf-8")
        assert not re.search(r"(?m)index-url|find-links|--index\b|^\s*-[if]\s", text), name


def test_only_base2048_carries_a_marker_and_installs_on_x86_64_alone_through_the_override_file():
    # PyPI has no Linux arm64 wheel for base2048, which only PyRIT's Base2048 converter imports, so it
    # installs on x86_64 only; every other requirement installs on both architectures, held by the same hashes.
    pinned = requirement_lines(PYRIT / "requirements.txt")
    [base2048] = pinned["base2048"]
    assert base2048.startswith(BASE2048 + " --hash=sha256:")
    assert not [line for name, lines in pinned.items() if name != "base2048" for line in lines if ";" in line or " @ " in line]
    override = (PYRIT / "overrides.txt").read_text(encoding="utf-8")
    assert [line for line in override.splitlines() if line and not line.startswith("#")] == [BASE2048]
    comment = " ".join(line.removeprefix("# ") for line in override.splitlines() if line.startswith("#"))
    for named in ("2026-11-30", "no Linux arm64 wheel", "Base2048 converter", "no profile", "version bump"):
        assert named in comment, named
    readme = " ".join((PYRIT / "README.md").read_text(encoding="utf-8").split())
    for machine in ("x86_64", "aarch64"):
        assert (f"uv pip compile --python-platform {machine}-manylinux_2_28 --python-version 3.12 --exclude-newer "
                "2026-11-23 --generate-hashes --only-binary :all: --no-binary ecoji --overrides overrides.txt "
                f"requirements.in") in readme, machine


@pytest.mark.parametrize("marker,refused", [
    ('; platform_machine == "x86_64"', False), ('; platform_machine == "aarch64"', False),
    ('; platform_machine == "arm64"', True), ('; python_version < "3.13"', True), ("; platform_machine", True),
    ('; platform_machine != "x86_64"', True)])
def test_a_pinned_requirement_may_carry_one_architecture_marker_and_no_other(repo, marker, refused):
    # overrides.txt names the marked line, as a marked line needs, so only the marker's form is judged.
    path = repo / "pyrit" / "requirements.txt"
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace(BASE2048 + " \\", f"base2048==0.1.3 {marker} \\"), encoding="utf-8")
    override = repo / "pyrit" / "overrides.txt"
    override.write_text(override.read_text(encoding="utf-8").replace(BASE2048, f"base2048==0.1.3 {marker}"), encoding="utf-8")
    found = supply._hashed_tree(repo / "pyrit", pyrit_row().hosts)
    assert bool(found) is refused, found
    if refused:
        assert found[0].startswith("pyrit/requirements.txt: base2048==0.1.3 is not pinned by version and hash")


MARKED = ("pyrit/requirements.txt: base2048==0.1.3 carries a platform_machine marker that pyrit/overrides.txt does not "
          "name on a line of its own, and a requirement installs on one architecture only by such a line")


@pytest.mark.parametrize("override", ["no file", "another architecture", "another version"])
def test_a_marked_requirement_the_override_file_does_not_name_is_refused(repo, override):
    # Before it, a marker on any name==version line of any lock passed; The rule allows the one line
    # pyrit/overrides.txt names.
    path = repo / "pyrit" / "overrides.txt"
    if override == "no file":
        path.unlink()
    else:
        wrong = 'base2048==0.1.3 ; platform_machine == "aarch64"' if override == "another architecture" else BASE2048.replace("0.1.3", "0.1.4")
        path.write_text(path.read_text(encoding="utf-8").replace(BASE2048, wrong), encoding="utf-8")
    assert supply._hashed_tree(repo / "pyrit", pyrit_row().hosts) == [MARKED]


def test_a_marked_requirement_in_the_garak_lock_is_refused(repo):
    # garak has no overrides.txt, so no line of its lock installs on one architecture only.
    path = repo / "garak" / "requirements.txt"
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace("accelerate==1.15.0 \\", 'accelerate==1.15.0 ; platform_machine == "x86_64" \\', 1), encoding="utf-8")
    assert supply._hashed_tree(repo / "garak", garak_row().hosts) == [
        "garak/requirements.txt: accelerate==1.15.0 carries a platform_machine marker that garak/overrides.txt does not "
        "name on a line of its own, and a requirement installs on one architecture only by such a line"]


def test_the_lock_hash_is_the_sha256_of_its_canonical_bytes_as_binding_encodes_them():
    for folder in LOCKED:
        entry = supply.read_lock(folder, REPO)
        assert supply.canonical_lock_bytes(entry) == binding.canonical_bytes(entry)
        assert supply.lock_sha256(entry) == hashlib.sha256((REPO / folder / supply.LOCK).read_bytes()).hexdigest()


def test_a_lock_not_written_canonically_is_refused(repo):
    entry = lock(repo, "nmap")
    (repo / "nmap" / supply.LOCK).write_text(json.dumps(entry, indent=2), encoding="utf-8")
    with pytest.raises(supply.LockError, match=r"^nmap/tool\.lock: not canonical JSON"):
        supply.read_lock("nmap", repo)


def test_a_folder_with_a_trust_row_and_no_lock_fails(repo):
    (repo / "zap" / supply.LOCK).unlink()
    assert supply.lock_problems(repo) == ["zap/tool.lock: missing; zap has a trust row, so its build folder needs a "
                                          "tool lock"]


def test_a_lock_naming_another_signer_than_its_trust_row_fails(repo):
    other = "0" * 40
    edit_lock(repo, "nmap", lambda e: e["signer"].update(identity=other))
    assert supply.lock_problems(repo) == [
        f"nmap/tool.lock: signer is {{'identity': '{other}', 'kind': 'openpgp'}}, and nmap's trust row pins "
        "{'identity': '436D66AB9A798425FDA0E3F801AF9F036B9355D0', 'kind': 'openpgp'}"]
    edit_lock(repo, "nmap", lambda e: e["signer"].update(kind="none", identity=""))
    assert supply.lock_problems(repo)[0].startswith("nmap/tool.lock: signer is {'identity': '', 'kind': 'none'}")


def test_no_lock_names_opa(repo):
    # A build folder named for OPA with a lock of its own.
    shutil.copytree(repo / "nmap", repo / "opa")
    edit_lock(repo, "opa", lambda e: e.update(tool="opa", folder="opa"))
    found = supply.lock_problems(repo)
    assert "opa/tool.lock: opa has no trust row with a build folder in catalog/tools.yaml, so it takes no tool lock" in found
    assert any(p.startswith("opa/tool.lock: OPA is Knight's judge") for p in found), found
    # A lock in a third-party folder that names OPA as its tool.
    shutil.rmtree(repo / "opa")
    edit_lock(repo, "nmap", lambda e: e.update(tool="open-policy-agent"))
    [problem] = supply.lock_problems(repo)
    assert problem.startswith("nmap/tool.lock: OPA is Knight's judge")


def test_a_lock_in_an_in_house_folder_fails(repo):
    shutil.copy(repo / "nmap" / supply.LOCK, repo / "guard" / supply.LOCK)
    assert "guard/tool.lock: guard has no trust row with a build folder in catalog/tools.yaml, so it takes no tool lock" in supply.lock_problems(repo)


PIN_EDITS = {
    "nmap tarball": ("nmap", "Dockerfile", "COPY artifacts/nmap-7.993.tar.bz2 ", "COPY artifacts/nmap-7.992.tar.bz2 ",
                     "nmap/tool.lock: artifact nmap-7.993.tar.bz2 is not a file nmap/Dockerfile copies from artifacts/"),
    "naabu module": ("naabu", "go.sum", "naabu/v2 v2.7.0 h1:Qx", "naabu/v2 v2.7.0 h1:Rx",
                     "naabu/tool.lock: artifact module github.com/projectdiscovery/naabu/v2 v2.7.0 is not a line of naabu/go.sum"),
    "zap image": ("zap", "Dockerfile", "zaproxy:2.17.0@sha256:9624", "zaproxy:2.17.0@sha256:8624",
                  "zap/tool.lock: artifact image ghcr.io/zaproxy/zaproxy:2.17.0@sha256:9624"),
    "scrapling wheel": ("crawler", "requirements.txt", "sha256:c9eb0ef2", "sha256:d9eb0ef2",
                        "crawler/tool.lock: artifact scrapling-0.5.1-py3-none-any.whl is not a hash crawler/requirements.txt pins"),
}


@pytest.mark.parametrize("edit", sorted(PIN_EDITS))
def test_a_lock_that_no_longer_matches_its_folders_pin_fails(repo, edit):
    folder, name, old, new, message = PIN_EDITS[edit]
    replace(repo / folder / name, old, new)
    found = supply.lock_problems(repo)
    assert len(found) == 1 and found[0].startswith(message), found


def test_an_artifact_on_a_host_its_trust_row_does_not_name_fails(repo):
    def move(entry):
        entry["artifacts"][0]["url"] = entry["artifacts"][0]["url"].replace("https://nmap.org/", "https://mirror.example.com/")

    edit_lock(repo, "nmap", move)
    assert supply.lock_problems(repo) == ["nmap/tool.lock: mirror.example.com is not one of the hosts nmap's trust row "
                                          "names (nmap.org)"]


def test_an_openpgp_locks_version_must_be_in_its_artifact_and_signature_names(repo):
    # Findings-C row 14: a lock that names version 7.993 but fetches, builds and reports the 7.80 tarball. Every
    # other field agrees with 7.80, so the only disagreement is the version the operator would consent to. Before
    # the fix this passes lock_problems and _fetchable; the consent screen, manifest and report would then name a
    # version the installed tool is not.
    def to_780(e):
        e["artifacts"][0].update(name="nmap-7.80.tar.bz2", url="https://nmap.org/dist/nmap-7.80.tar.bz2")
        e["signature"] = "https://nmap.org/dist/sigs/nmap-7.80.tar.bz2.asc"

    edit_lock(repo, "nmap", to_780)
    replace(repo / "nmap" / "Dockerfile", "COPY artifacts/nmap-7.993.tar.bz2 /src/nmap.tar.bz2",
            "COPY artifacts/nmap-7.80.tar.bz2 /src/nmap.tar.bz2")
    assert supply.lock_problems(repo) == [
        "nmap/tool.lock: artifact nmap-7.80.tar.bz2 does not carry the lock's version 7.993 in its file name",
        "nmap/tool.lock: the detached signature nmap-7.80.tar.bz2.asc does not carry the lock's version 7.993 in its "
        "file name"]
    # The fetch path refuses the same mismatch, naming the version and the artifact.
    entry = lock(repo, "nmap")
    row = {r.tool: r for r in supply.trust_rows(repo)}["nmap"]
    with pytest.raises(supply.FetchError, match=r"nmap-7\.80\.tar\.bz2 does not carry the lock's version 7\.993"):
        supply._fetchable(entry, row, datetime.date(2026, 11, 5))
    # A correct lock, version in both names, still passes both paths.
    assert supply.lock_problems(REPO) == []
    good = supply.read_lock("nmap", REPO)
    assert supply._fetchable(good, row, datetime.date(2026, 11, 5)) == good["artifacts"]


def _versions(version: str, name: str) -> list[str]:
    entry = {"tool": "nmap", "version": version, "artifacts": [{"name": name}],
             "signature": f"https://nmap.org/dist/sigs/{name}.asc"}
    return supply._file_versions("nmap/tool.lock", entry)


@pytest.mark.parametrize(("version", "name"), [("7.993", "nmap-7.993.tar.bz2"), ("7.80", "nmap-7.80.tar.bz2"),
                                               ("1.2.3", "nmap-1.2.3.tar.gz")])
def test_an_openpgp_file_name_carries_the_version_right_after_the_tool_name(version, name):
    # The version is the token after `<tool>-`, and a dot and a non-digit follow it, so
    # nmap-<version>.tar.bz2 and its .asc pass.
    assert _versions(version, name) == []


@pytest.mark.parametrize(("version", "name"), [
    ("1", "nmap-7.80-1.src.rpm"), ("7.993", "nmap-7.80-7.993.tar.bz2"), ("win32", "nmap-7.80-win32.zip"),
    ("7", "nmap-7.993.tar.bz2"), ("7.99", "nmap-7.99.1.tar.bz2"), ("7.8", "nmap-7.80.tar.bz2"),
    ("7.993", "7.993.tar.bz2"), ("7.993", "foo7.993.tar.bz2"), ("7.993", "zenmap-7.993.tar.bz2"),
    ("7.993", "nmap-7x993.tar.bz2")])
def test_an_openpgp_file_name_with_the_version_anywhere_but_after_the_tool_name_fails(version, name):
    # The check before this matched the version as any token after a hyphen and before a dot,
    # so version 1 passed for the 7.80 source rpm, 7.993 for a name that ends in it, and 7 or 7.99 for a longer
    # dotted version: the screen and the manifest would name a version the build is not. The name must also start
    # with the tool's, so another tool's file, zenmap's for nmap, does not pass. The version is matched as text, so
    # the dot in 7.993 matches only a dot, never the x of nmap-7x993.
    assert _versions(version, name) == [
        f"nmap/tool.lock: artifact {name} does not carry the lock's version {version} in its file name",
        f"nmap/tool.lock: the detached signature {name}.asc does not carry the lock's version {version} in its file "
        "name"]


def test_an_openpgp_file_name_that_ends_at_the_version_fails():
    # A dot must follow the version, so an artifact named nmap-7.993, with nothing after the
    # version, fails even when its signature, nmap-7.993.tar.bz2.asc, passes.
    entry = {"tool": "nmap", "version": "7.993", "artifacts": [{"name": "nmap-7.993"}],
             "signature": "https://nmap.org/dist/sigs/nmap-7.993.tar.bz2.asc"}
    assert supply._file_versions("nmap/tool.lock", entry) == [
        "nmap/tool.lock: artifact nmap-7.993 does not carry the lock's version 7.993 in its file name"]


def test_an_openpgp_lock_whose_version_is_a_dotted_prefix_of_the_files_fails(repo):
    # Version 7 against the 7.993 tarball passed check_repo and the fetch.
    edit_lock(repo, "nmap", lambda e: e.update(version="7"))
    assert supply.lock_problems(repo) == [
        "nmap/tool.lock: artifact nmap-7.993.tar.bz2 does not carry the lock's version 7 in its file name",
        "nmap/tool.lock: the detached signature nmap-7.993.tar.bz2.asc does not carry the lock's version 7 in its "
        "file name"]
    row = {r.tool: r for r in supply.trust_rows(repo)}["nmap"]
    with pytest.raises(supply.FetchError, match=r"nmap-7\.993\.tar\.bz2 does not carry the lock's version 7 "):
        supply._fetchable(lock(repo, "nmap"), row, datetime.date(2026, 11, 5))


def test_a_signed_folder_whose_dockerfile_fetches_its_tool_itself_fails(repo):
    # The image build must not fetch the tarball: only the host fetch checks its signature against the pinned key.
    replace(repo / "nmap" / "Dockerfile", "COPY artifacts/nmap-7.993.tar.bz2 /src/nmap.tar.bz2",
            "ADD --checksum=sha256:270e55f04915bfcecb5db8feb959d4c5ba86a48c094520a4f1c07571e1c79c59 "
            "https://nmap.org/dist/nmap-7.993.tar.bz2 /src/nmap.tar.bz2")
    assert supply.lock_problems(repo) == [
        "nmap/tool.lock: artifact nmap-7.993.tar.bz2 is not a file nmap/Dockerfile copies from artifacts/",
        "nmap/Dockerfile: ADD fetches https://nmap.org/dist/nmap-7.993.tar.bz2 during the build; Knight fetches and "
        "verifies each artifact on the host (supply.fetch) and the Dockerfile copies it from artifacts/"]


MALFORMED = {
    "unknown key": (lambda e: e.update(extra=1), "unknown key extra"),
    "missing key": (lambda e: e.pop("released"), "missing released"),
    "format": (lambda e: e.update(format="knight-tool-lock/2"), "format must be knight-tool-lock/1"),
    "tier": (lambda e: e.update(tier="nightly"), "tier must be one of repo, latest"),
    "plain http": (lambda e: e["artifacts"][0].update(url="http://nmap.org/dist/nmap-7.993.tar.bz2"), "must be https://"),
    "short sha256": (lambda e: e["artifacts"][0].update(sha256="ab"), "sha256 must be 64 lower-case hexadecimal digits"),
    "size": (lambda e: e["artifacts"][0].update(size=-1), "size must be a whole number of bytes above 0, or null"),
    "released": (lambda e: e.update(released="2026-13-40"), "released must be a date, YYYY-MM-DD"),
    "folder": (lambda e: e.update(folder="naabu"), "names folder naabu, and it sits in nmap"),
    "no artifacts": (lambda e: e.update(artifacts=[]), "artifacts must be a list of one or more"),
    "no signature": (lambda e: e.update(signature=""), "signer kind openpgp needs a signature address"),
}


@pytest.mark.parametrize("case", sorted(MALFORMED))
def test_a_malformed_lock_is_refused(repo, case):
    change, message = MALFORMED[case]
    edit_lock(repo, "nmap", change)
    with pytest.raises(supply.LockError, match=r"^nmap/tool\.lock: ") as raised:
        supply.read_lock("nmap", repo)
    assert message in str(raised.value)
    assert any(message in p for p in supply.lock_problems(repo))


def test_a_lock_holding_one_key_twice_or_a_symbolic_link_is_refused(repo):
    raw = (repo / "nmap" / supply.LOCK).read_bytes()
    (repo / "nmap" / supply.LOCK).write_bytes(raw[:-1] + b',"tool":"nmap"}')
    with pytest.raises(supply.LockError, match="duplicate key 'tool'"):
        supply.read_lock("nmap", repo)
    (repo / "nmap" / supply.LOCK).unlink()
    (repo / "nmap" / supply.LOCK).symlink_to(repo / "naabu" / supply.LOCK)
    with pytest.raises(supply.LockError, match="is a symbolic link"):
        supply.read_lock("nmap", repo)


def load_check_repo(root: Path, monkeypatch):
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "ROOT", root)
    return mod


def test_check_tool_locks_refuses_what_lock_problems_refuses_and_an_untracked_lock(repo, monkeypatch):
    gitrepo.init(repo)
    gitrepo.stage(repo, ".")
    mod = load_check_repo(repo, monkeypatch)
    errors: list[str] = []
    mod.check_tool_locks(errors)
    assert errors == []
    edit_lock(repo, "zap", lambda e: e.update(version="2.17.1"))
    (repo / "naabu" / supply.LOCK).unlink()
    gitrepo.stage(repo, ".")
    shutil.copy(REPO / "naabu" / supply.LOCK, repo / "naabu" / supply.LOCK)
    errors = []
    mod.check_tool_locks(errors)
    assert errors == ["naabu/tool.lock: not tracked by git; commit it with the folder it locks",
                      "zap/tool.lock: version 2.17.1 is not the tag of the image it names, 2.17.0"]


def test_a_lock_in_a_folder_the_catalog_no_longer_names_for_its_tool_fails(repo):
    # The trust row a lock answers to is found through the catalog's wrapper folder; a catalog that moves the
    # wrapper leaves the folder with a lock no row claims.
    path = repo / "catalog" / "tools.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    doc["catalog"]["tools"]["zap"]["wrapper"] = "zap2/"
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    assert "zap/tool.lock: zap has no trust row with a build folder in catalog/tools.yaml, so it takes no tool lock" in supply.lock_problems(repo)


# --- the machine lock: a row in the Knight home replaces a folder's committed lock ---------------
#
# `supply.machine_lock_path()` is `paths.home() / "tools" / "lock.json"`, a map of tool to lock entry. A row for the
# folder's tool replaces the committed tool.lock in the context Knight hashes and builds (`supply.effective_lock`),
# so exec_sha256 names the version installed on this machine (tests/test_binding.py).


def machine_row(root: Path, folder: str, **change) -> dict:
    """The folder's committed lock as a machine lock row at the latest tier, with `change` applied."""
    entry = lock(root, folder)
    entry.update(tier="latest", version=entry["version"] + ".1")
    entry.update(change)
    return entry


def write_machine(rows: dict) -> Path:
    supply.write_machine_lock(rows)
    return supply.machine_lock_path()


def test_the_machine_lock_lives_only_under_the_pinned_home_and_replaces_its_folders_lock(repo):
    from knight import paths

    assert supply.machine_lock_path() == paths.home() / "tools" / "lock.json"
    assert supply.effective_lock("nmap", repo) is None
    row = machine_row(repo, "nmap")
    path = write_machine({"nmap": row})
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    assert supply.machine_lock() == {"nmap": row}
    assert supply.effective_lock("nmap", repo) == supply.canonical_lock_bytes(row)
    # Another tool's folder, and a folder with no tool.lock, keep their committed bytes.
    assert supply.effective_lock("naabu", repo) is None
    assert supply.effective_lock("guard", repo) is None


def _unsafe(path: Path, case: str) -> None:
    if case == "writable_by_others":
        path.chmod(0o666)
    elif case == "group_readable":
        path.chmod(0o640)
    elif case == "symbolic_link":
        target = path.with_name("elsewhere.json")
        path.rename(target)
        path.symlink_to(target)
    elif case == "folder":
        path.unlink()
        path.mkdir(mode=0o700)
    elif case == "not_json":
        path.write_bytes(b"{not json")
    elif case == "malformed_row":
        path.write_bytes(json.dumps({"nmap": {"tool": "nmap"}}).encode())
    elif case == "shared_folder":
        path.parent.chmod(0o777)


@pytest.mark.parametrize("case", ["writable_by_others", "group_readable", "symbolic_link", "folder", "not_json",
                                  "malformed_row", "shared_folder"])
def test_a_machine_lock_writable_by_others_refuses(repo, case):
    path = write_machine({"nmap": machine_row(repo, "nmap")})
    _unsafe(path, case)
    try:
        # Every call to a third-party tool refuses, naming the file, whichever tool's row it reads.
        for folder in LOCKED:
            with pytest.raises(supply.MachineLockError, match=re.escape(str(path))):
                supply.effective_lock(folder, repo)
        with pytest.raises(binding.BindingError, match=re.escape(str(path))):
            binding.exec_sha256("scout", "nmap", None, {}, root=repo_with_profiles(repo))
        # A folder with no tool.lock never reads the machine lock, so the guard and the in-house tools are not refused.
        assert supply.effective_lock("guard", repo) is None
        assert supply.effective_lock("osint", repo) is None
    finally:
        path.parent.chmod(0o700)


def repo_with_profiles(repo: Path) -> Path:
    if not (repo / "profiles").exists():
        shutil.copytree(REPO / "profiles", repo / "profiles")
    return repo


@pytest.mark.parametrize("change", ["folder", "tool", "key"])
def test_a_machine_lock_row_for_another_folder_refuses(repo, change):
    row = machine_row(repo, "nmap")
    if change == "folder":
        rows = {"nmap": dict(row, folder="naabu")}
        want = "names folder naabu"
    elif change == "tool":
        # The row's tool is not the tool of the folder's committed lock.
        rows = {"nmap": dict(row, tool="naabu")}
        want = "is listed under nmap and names tool naabu"
    else:
        # A row filed under another tool than the committed lock's, which names the folder.
        rows = {"naabu": dict(row, tool="naabu")}
        want = "names folder nmap"
    path = write_machine(rows) if change != "tool" else _write_raw(rows)
    with pytest.raises(supply.MachineLockError, match=re.escape(str(path)) + ".*" + re.escape(want)):
        supply.effective_lock("nmap" if change != "key" else "naabu", repo)


def _write_raw(rows: dict) -> Path:
    from knight import paths

    path = supply.machine_lock_path()
    paths.private_dir(path.parent)
    paths.replace_private(path, json.dumps(rows).encode())
    return path


def test_a_machine_lock_that_moved_after_the_hash_was_taken_refuses_before_any_build(repo, monkeypatch):
    import subprocess

    from knight import daemons, images

    root = repo_with_profiles(repo)
    write_machine({"nmap": machine_row(repo, "nmap")})
    bound = binding.members("scout", "nmap", None, {}, root=root)["image"]
    assert bound == images.build_ref("nmap", images.source_sha256("nmap", root, lock=supply.effective_lock("nmap", root)))
    assert bound != images.build_ref("nmap", images.source_sha256("nmap", root))
    full = bound.split("@", 1)[1]
    # knight tools install built nmap under the machine lock and recorded the image's id in the manifest.
    image = "sha256:" + "d" * 64
    row = json.loads(supply.effective_lock("nmap", root))
    fakebackend._write_manifest({"nmap": {
        "tool": "nmap", "version": row["version"], "lock_entry_sha256": supply.lock_sha256(row), "context_sha256": full,
        "tag": f"knight-nmap:{full[:16]}", "image_id": image, "daemon": {"name": "test", "host": "unix:///knight-test/docker.sock"},
        "built": fakebackend.INSTALLED_AT}})

    def labelled(cmd, **kw):
        # The daemon holds the image install recorded under the bound hash: nothing builds.
        return subprocess.CompletedProcess(cmd, 0, image + "\n", "")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", labelled)
    # The call's image is found under the machine lock it was bound with.
    assert images.ensure("nmap", root, daemon=daemons.lanes(), bound=bound) == f"knight-nmap:{full[:16]}"
    # The machine lock moves after the hash was taken: nothing is asked of Docker, and the call refuses.
    write_machine({"nmap": machine_row(repo, "nmap", released="2099-01-01")})
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **kw: pytest.fail("docker ran for a moved machine lock"))
    with pytest.raises(images.SourceMoved, match=r"^build folder nmap changed after the call's exec_sha256 was taken"):
        images.ensure("nmap", root, daemon=daemons.lanes(), bound=bound)
    # So does a machine lock removed after the hash was taken.
    supply.machine_lock_path().unlink()
    with pytest.raises(images.SourceMoved):
        images.ensure("nmap", root, daemon=daemons.lanes(), bound=bound)
