"""The proxy exit test: a replay of a finding on the lab's TLS responder runs through
Knight's egress proxy as `knight run` runs it, its exchange is ended, sealed and hashed, a tool that ignores the proxy
gets nothing, a marker aimed at another name never leaves, and the call's authority is gone at the end.

The live tests run in the lab-2 job alone, with the lab up under the injection and tls profiles (tls_lab). The main
test seeds one candidate finding at https://tls.lab.test/ (`seeded`), replays it twice with `knight run`, then holds:

- the exchange: the call's `call` entry says the proxy framed two requests, each the one built for the finding and
  each the one the tool says it wrote, and the responder logged both; the sealed log opens through records.open, its
  hash is the chain's, and its request and reply frames hash to the chain's lists;
- the authority: its make entry, its end entry and the tool's start come in that order in the chain, the end entry
  says one leaf and a zeroed key, and at the proxy's start the authority signs nothing more;
- the key: egress._new_key is wrapped, so the test keeps its own copy of every key the call made (the authority's
  and the leaf's), and none of their bytes, in any form `key_forms` lists, is in a file under the Knight home, the
  engagement folder or the temp roots, nor in the docker inspect of the guard, the proxy or the tool, each of which
  runs with Docker's log driver none, so Docker keeps no log of them; the call's trust folder is gone after it;
- the close: after a halt and `close.close`, no file in the engagement folder holds the authority's certificate or a
  key byte;
- the wire, with the lab-2 capture: no packet to the responder starts with a request line, its leg opens with a TLS
  handshake record, and every packet Knight's side sent in the call's window went to the approved address on 443
  from the guard's address alone, which is the proxy's path: the guard opens the address to the proxy's user only.

Three controls must each fail on their own, run in one guarded call with a proxy for tls.lab.test through
container.Docker.run, as tests/live/test_egress_live.py runs its calls (`made`): the tool's own dial of the
responder gets no connection; a request for the sink's name, offscope.lab.test, by a tunnel and by an absolute-form
request with a marker in its path, is refused `host`, the sealed log holds no frame with the marker or the name, the
sink logs no hit and the capture holds no packet to the sink; and a tool that trusts another authority's certificate
fails its handshake, while the same tunnel under the call's own trust file reaches the responder. The proxy's own
marker counts say the same: one marker refused, none sent.

The wire check has its own control: a plain HTTP request to the lab's lure, which the same check over the capture
finds by its request line, so a check that could not read a request line would fail there.

The finding is seeded in process: ZAP's baseline call goes through the real gate and run loop behind the fake backend
(tests/fakebackend.py), whose ZAP answers one Content Security Policy alert at https://tls.lab.test/, so no ZAP
container runs. The fake's manifest rows are put back after it, so the replay and its proxy run on the real daemon as
`knight run` runs them. A unit test here runs the same seed against the real gate off the lab.

The lab jobs take the lab down with main's pinned line, which names lab.PROFILES and so leaves tls out, as it leaves
ai out; tls_lab removes the responder, its filler and its volume in a finally (`remove_tls`). The main test prints its
wall time beside the module's row in scripts/lab-minutes.toml and the job's recorded total. Opt in with
KNIGHT_LAB_TESTS=1; the witness halves need the capture the lab-2 job records (KNIGHT_WITNESS_PCAP). Every docker
command goes through livelab.docker.
"""

from __future__ import annotations

import base64
import hashlib
import inspect
import json
import os
import secrets
import shlex
import shutil
import stat
import sys
import tempfile
import time
import tomllib
import types
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import fakebackend
import livelab
import test_egress_live as egress_live
import witness
from knight import audit, cli, close, container, daemons, egress, findings, lab, paths, records, run, supply
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from opabin import needs_opa

ROOT = Path(__file__).resolve().parents[2]
MODULE = "tests/live/test_m5_proxy_exit.py"
MINUTES = ROOT / "scripts" / "lab-minutes.toml"
# The job whose live step lists this module: lab-2 and not lab-3, so lab-3's
# recorded minutes stay under the warning line.
JOB = "lab-2"
# scripts/check_repo.py LAB_STOP_SECONDS: the line a lab job's recorded minutes may not pass.
STOP_SECONDS = 2400

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)
live_witness = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None or witness.capture_path(os.environ) is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and a capture witness (KNIGHT_WITNESS_PCAP)",
)

PORT = lab.TLS_PORT
SEED = "m5-proxy-seed"
REPLAY = "m5-proxy-replay"
SENDS = 2
# The sink's name: the lab's off-scope host, which no call here may reach.
OTHER = "offscope.lab.test"
PYTHON = egress_live.PYTHON
FLUSH_SECONDS = 10
HARDENING = ("--cap-drop", "ALL", "--user", "65534:65534", "--read-only", "--security-opt", "no-new-privileges:true")
REAL_START = egress.start
REAL_MEMORY = container.Docker._memory
REAL_NEW_KEY = egress._new_key
# The first words of a request line, as a payload to a web port would start with one.
METHODS = (b"GET ", b"HEAD ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ", b"OPTIONS ", b"CONNECT ", b"TRACE ")
# A TLS handshake record (content type 22) of any protocol version from 1.0 on.
HANDSHAKE = b"\x16\x03"
CHUNK = 1 << 20

# ZAP's baseline on the call's https origin, as the fake backend answers it: one Content Security Policy alert at the
# responder's root, the shape tests/test_run.py zap_report builds for Juice Shop.
SEED_CALL = {"run_id": SEED, "lane": "web", "tool": "zap", "profile": "baseline", "target": lab.TLS_HOST,
             "inputs": {"scheme": "https", "port": PORT, "spider_minutes": 1, "max_depth": 3}}
SEED_REPORT = json.dumps({"@programName": "ZAP", "@version": "2.17.0", "site": [{
    "@name": f"https://{lab.TLS_HOST}", "@host": lab.TLS_HOST, "@port": str(PORT), "@ssl": "true",
    "alerts": [{"pluginid": "10038", "alertRef": "10038-1", "alert": "Content Security Policy (CSP) Header Not Set",
                "riskcode": "2", "confidence": "3", "cweid": "693", "wascid": "15", "desc": "<p>x</p>",
                "instances": [{"uri": f"https://{lab.TLS_HOST}/", "method": "GET", "param": "", "attack": "",
                               "evidence": "", "otherinfo": ""}]}],
}]}).encode()


# --- the key's copy and the search for it --------------------------------------------------------------------------


def key_forms(key: ec.EllipticCurvePrivateKey) -> list[bytes]:
    """Every form of `key` the search looks for: its 32-byte scalar raw, in hexadecimal and in base64, and its PKCS8
    and traditional encodings in DER, in PEM and as the PEM's base64 on one line."""
    scalar = key.private_numbers().private_value.to_bytes(32, "big")
    forms = [scalar, scalar.hex().encode(), scalar.hex().upper().encode(), base64.b64encode(scalar)]
    none = serialization.NoEncryption()
    for kind in (serialization.PrivateFormat.PKCS8, serialization.PrivateFormat.TraditionalOpenSSL):
        der = key.private_bytes(serialization.Encoding.DER, kind, none)
        forms += [der, key.private_bytes(serialization.Encoding.PEM, kind, none), base64.b64encode(der)]
    return forms


def certificate_forms(pem: bytes) -> list[bytes]:
    """The authority certificate as a file could hold it: its PEM, its DER, and the DER's base64 on one line."""
    der = x509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER)
    return [pem, der, base64.b64encode(der)]


class Kept:
    """The test's own copy of each key egress._new_key makes while it is wrapped (`wrap`), for the search."""

    def __init__(self) -> None:
        self.keys: list[ec.EllipticCurvePrivateKey] = []

    def wrap(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def new_key() -> ec.EllipticCurvePrivateKey:
            key = REAL_NEW_KEY()
            self.keys.append(key)
            return key

        monkeypatch.setattr(egress, "_new_key", new_key)

    def needles(self) -> list[bytes]:
        return [form for key in self.keys for form in key_forms(key)]


def holds(data: bytes, needles: Iterable[bytes]) -> bool:
    return any(n in data for n in needles)


def file_holds(path: Path, needles: list[bytes], chunk: int = CHUNK) -> bool:
    """Whether the file holds a needle, read in chunks that overlap by the longest needle, so one cut in two counts."""
    keep = max(len(n) for n in needles) - 1
    tail = b""
    with path.open("rb") as f:
        while block := f.read(chunk):
            window = tail + block
            if holds(window, needles):
                return True
            tail = window[-keep:] if keep else b""
    return False


def regular_files(root: Path, since: float | None) -> Iterator[Path]:
    """Each regular file under `root`, links never followed, and with `since` only those changed at or after it."""
    for folder, _dirs, names in os.walk(root, onerror=lambda exc: None):
        for name in names:
            path = Path(folder) / name
            try:
                st = path.lstat()
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and (since is None or st.st_mtime >= since):
                yield path


def holding(roots: Iterable[tuple[Path, float | None]], needles: list[bytes]) -> list[str]:
    """The files under each (root, since) that hold a needle. A file this user may not read is skipped: Knight writes
    every file it keeps as this user."""
    seen: set[Path] = set()
    found = []
    for root, since in roots:
        if not root.is_dir():
            continue
        for path in regular_files(root, since):
            if path in seen:
                continue
            seen.add(path)
            try:
                if file_holds(path, needles):
                    found.append(str(path))
            except OSError:
                continue
    return sorted(found)


def temp_roots() -> list[Path]:
    """The temp roots a call may write under: Python's, and the system's two."""
    return list(dict.fromkeys(Path(p) for p in (tempfile.gettempdir(), "/tmp", "/var/tmp")))


def trust_folders() -> set[str]:
    """The call trust folders container.Docker.run makes (`knight-egress-trust-*`) in the temp root now."""
    return {p.name for p in Path(tempfile.gettempdir()).glob("knight-egress-trust-*")}


# --- the sealed log ------------------------------------------------------------------------------------------------


def frames(log: bytes) -> list[tuple[bytes, bytes]]:
    """The (kind, body) of each frame of a proxy's log: a four-byte big-endian length of kind and body, then both."""
    out, at = [], 0
    while at < len(log):
        assert at + 4 <= len(log), f"the log ends inside a frame's length at byte {at}"
        length = int.from_bytes(log[at:at + 4], "big")
        assert 1 <= length <= 1 + egress.CHUNK and at + 4 + length <= len(log), f"the frame at byte {at} has length {length}"
        out.append((log[at + 4:at + 5], log[at + 5:at + 4 + length]))
        at += 4 + length
    return out


def exchanges(log: bytes) -> list[tuple[bytes, bytes | None]]:
    """The (request, reply) of each exchange in the log: a run of Q frames, then the run of A frames after it, if any."""
    out: list[tuple[bytes, bytes | None]] = []
    for kind, body in frames(log):
        assert kind in (b"Q", b"A"), f"the log holds a {kind!r} frame"
        if kind == b"Q" and (not out or out[-1][1] is not None):
            out.append((body, None))
        elif kind == b"Q":
            out[-1] = (out[-1][0] + body, None)
        else:
            assert out, "the log's first frame is a reply"
            out[-1] = (out[-1][0], (out[-1][1] or b"") + body)
    return out


def opened(eng: str, digest: str) -> bytes:
    """The sealed object `digest` of the engagement, opened through records.open and checked against the hash."""
    reader = records.open(eng)
    _, name_key = reader._keys()
    blob = records.evidence_path(eng, name_key, digest).read_bytes()
    return reader._open(blob, records.EVIDENCE, digest)


# --- the wire ------------------------------------------------------------------------------------------------------


def request_lines(packets: Iterable[witness.Packet], address: str, port: int) -> list[witness.Packet]:
    """The TCP packets to `address`:`port` whose payload starts with a request line's first word."""
    return [p for p in packets if p.proto == witness.TCP and p.dst == address and p.dport == port and p.payload.startswith(METHODS)]


def handshakes(packets: Iterable[witness.Packet], address: str, port: int) -> list[witness.Packet]:
    """The TCP packets to `address`:`port` whose payload starts with a TLS handshake record."""
    return [p for p in packets if p.proto == witness.TCP and p.dst == address and p.dport == port and p.payload.startswith(HANDSHAKE)]


# --- the time ------------------------------------------------------------------------------------------------------


def timing_line(seconds: float, doc: dict[str, Any]) -> str:
    """What the main test prints of its cost, beside the record of the job that runs it (JOB) in scripts/lab-minutes.toml."""
    job = doc[JOB]
    total = job["setup_seconds"] + job["install_seconds"] + sum(job["modules"].values())
    return (f"m5 proxy timing: {seconds:.1f} s for the TLS exchange test; {MODULE} records {job['modules'][MODULE]:g} s "
            f"and {JOB} {total:.0f} s in scripts/lab-minutes.toml, against the {STOP_SECONDS} s stop line")


# --- the seed ------------------------------------------------------------------------------------------------------


def seeded(eng: str, verified: dict[str, Any], public: Path, address: str) -> dict[str, Any]:
    """One candidate finding at https://tls.lab.test/ in the engagement's chain: ZAP's baseline through the real gate
    and run loop behind the fake backend, which names tls.lab.test at `address` and answers SEED_REPORT. The manifest
    the fake rewrites is put back after it, byte for byte, or removed when there was none."""
    manifest = supply.manifest_path()
    held = manifest.read_bytes() if manifest.exists() else None
    try:
        with pytest.MonkeyPatch.context() as mp:
            fake = fakebackend.install(mp, fakebackend.FakeBackend(names={lab.TLS_HOST: address}))
            # The run loop names its daemon first (run._execute: daemons.for_call -> daemons.lanes -> docker context
            # inspect), and fakebackend.install hides docker from PATH to catch a reach around its seam. The daemon it
            # names must be the fake's own, whose host container.backend maps back to this fake; the real lanes daemon's
            # host would be read as a down daemon ("Cannot connect"). So lanes is stubbed to the fake's daemon and the
            # other-daemon lookups to None, exactly as conftest does for the unit tests, so the seed runs behind the fake.
            mp.setattr(daemons, "lanes", lambda path=None: fake.daemon)
            mp.setattr(daemons, "knight_re", lambda: None)
            mp.setattr(daemons, "knight_net", lambda: None)
            fake.answers["zap.baseline"] = lambda r: SEED_REPORT
            result = run.execute({**SEED_CALL, "engagement": eng}, verified, public)
    finally:
        if held is None:
            manifest.unlink(missing_ok=True)
        else:
            paths.replace_private(manifest, held)
    assert result.status == "done", result.reasons
    (found,) = [f for f in findings.collect(eng) if f["target"] == lab.TLS_HOST]
    return found


def closed(eng: str, verified: dict[str, Any], keys: Path, public: Path) -> None:
    """Halt the engagement, then close it as its operator with the scope key livelab.signed wrote under `keys`."""
    audit.halt(eng, "the proxy exit test is over", "operator")
    assert audit.halted(eng)
    close.close(eng, verified["operator"], keys / f"{eng}.key", public, verified_scope=verified)


# --- the lab -------------------------------------------------------------------------------------------------------


def _docker(*args: str, **options: Any) -> str:
    out = livelab.docker(*args, **options)
    assert out.returncode == 0, f"docker {' '.join(args[:3])} failed: {out.stderr.strip()[-300:]}"
    return out.stdout.strip()


def address_of(name: str) -> str:
    fmt = '{{(index .NetworkSettings.Networks "%s").IPAddress}}' % lab.NETWORK
    return _docker("inspect", "-f", fmt, name)


def service(name: str) -> str:
    return f"{lab.PROJECT}-{name}-1"


def logged(name: str, since: str, prefix: str) -> list[str]:
    """The lines of the lab service's log since `since` that start with `prefix`."""
    out = livelab.docker("logs", "--since", since, service(name))
    assert out.returncode == 0, out.stderr
    return [line for line in (out.stdout + out.stderr).splitlines() if line.startswith(prefix)]


def lab_hosts() -> set[str]:
    names = livelab.ps("--filter", f"label=com.docker.compose.project={lab.PROJECT}", "--format", "{{.Names}}")
    return {address_of(name) for name in names} - {""}


def gateways() -> set[str]:
    out = json.loads(_docker("network", "inspect", "-f", "{{json .IPAM.Config}}", lab.NETWORK))
    return {row["Gateway"] for row in out if row.get("Gateway")}


def now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def tls_volume() -> str:
    """The Docker name of the volume the tls responder's pair lives in, as lab/compose.yaml names it."""
    doc = yaml.safe_load(lab.compose_file().read_text(encoding="utf-8"))
    return str(doc["volumes"][lab.TLS_VOLUME]["name"])


def remove_tls() -> None:
    """Remove the tls responder and its filler, then their volume and the lab certificate's folder. A removal Docker
    refuses fails the test, since a responder left up would outlive the lab job's pinned down line."""
    compose = ("compose", "-p", lab.PROJECT, "-f", str(lab.compose_file()), "--profile", lab.TLS, "--profile", lab.TLS_PAIR,
               "rm", "--stop", "--force", lab.TLS_SERVICE, lab.TLS_PAIR)
    failed = []
    for args in (compose, ("volume", "rm", "--force", tls_volume())):
        out = livelab.docker(*args, timeout=180)
        if out.returncode != 0:
            failed.append(f"docker {' '.join(args[:2])} exited {out.returncode}: {out.stderr.strip()[-300:]}")
    shutil.rmtree(lab.tls_folder(), ignore_errors=True)
    assert failed == [], failed


@pytest.fixture
def tls_lab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The lab up with the injection and tls profiles under this test's own Knight home, so the lab certificate the
    proxy's upstream trust is read from (lab.trust) is the home's, and the tls services removed after the test, in a
    finally, so they go when the body raises and when the lab does not come up (`remove_tls`)."""
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    try:
        lab.up(injection=True, tls=True)
        yield
    finally:
        remove_tls()


# One connection and, with a request, that request sent and the first of its answer read. A port with no listener
# refuses the attempt, which still puts the packet on the wire.
CLIENT = """
import socket, sys
address, port = sys.argv[1], int(sys.argv[2])
request = sys.argv[3].encode("ascii") if len(sys.argv) > 3 else b""
try:
    conn = socket.create_connection((address, port), 2)
except OSError:
    sys.exit(0)
if request:
    conn.sendall(request)
    conn.recv(1024)
conn.close()
"""


def lure_image() -> str:
    compose = yaml.safe_load(lab.compose_file().read_text(encoding="utf-8"))
    return str(compose["services"]["lure"]["image"])


def client(address: str, port: int, request: str = "") -> None:
    args = [address, str(port)] + ([request] if request else [])
    _docker("run", "--rm", "--network", lab.NETWORK, *HARDENING, "--entrypoint", PYTHON, lure_image(), "-c", CLIENT,
            *args, timeout=90)


def flushed(pcap: Path, address: str) -> list[witness.Packet]:
    """The packets the capture holds from before a sentinel: a connection attempt the test makes on a random port of
    `address`, read until it shows, so the capture has caught up with the wire."""
    port = 20000 + secrets.randbelow(40000)
    sent_ns = time.time_ns()
    client(address, port)
    # The wait runs from the end of the first read: a capture of a million packets takes as long to read once as the whole wait.
    deadline = None
    while True:
        capture = witness.read_capture(pcap.read_bytes(), live=True)
        deadline = deadline or time.monotonic() + FLUSH_SECONDS
        assert capture.malformed == [], f"the capture holds records the reader cannot read: {capture.malformed[:5]}"
        sentinel = [p.ns for p in capture.packets if p.dst == address and p.dport == port and p.ns >= sent_ns]
        if sentinel:
            return [p for p in capture.packets if p.ns < sentinel[0]]
        assert time.monotonic() < deadline, f"the capture never showed the sentinel to {address}:{port} within {FLUSH_SECONDS} s"
        time.sleep(0.2)


def test_the_capture_wait_runs_from_the_end_of_the_first_read(tmp_path, monkeypatch):
    # Failed before: the ten seconds ran from before the first read, as in the M3 exit test (tests/test_witness.py).
    import test_witness

    test_witness.hold_the_wait(tmp_path, monkeypatch, sys.modules[__name__], "client")


def cli_run(tmp: Path, path: Path, public: Path, call: dict[str, Any]) -> int:
    file = tmp / f"{call['run_id']}.json"
    file.write_text(json.dumps(call), encoding="utf-8")
    return cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(file)])


# The controls' tool, from the osint image as tests/live/test_egress_live.py runs it: its own dial of the responder;
# a tunnel and an absolute-form request for the sink's name, the second with the marker in its path; then a tunnel
# for the call's name under another authority's certificate, and the same under the call's own trust file.
CONTROLS = """\
import json, socket, ssl

ADDRESS, PORT, SECONDS, PROXY = @ADDRESS@, @PORT@, @SECONDS@, @PROXY@
HOST, OTHER, MARKER, FOREIGN, TRUST = @HOST@, @OTHER@, @MARKER@, @FOREIGN@, @TRUST@


def dial():
    try:
        socket.create_connection((ADDRESS, PORT), timeout=SECONDS).close()
    except ConnectionRefusedError:
        return "refused"
    except TimeoutError:
        return "timeout"
    except OSError as exc:
        return type(exc).__name__
    return "connected"


def answered(got):
    head = got.split(b"\\r\\n\\r\\n", 1)[0].decode("ascii", "replace").split("\\r\\n")
    fields = dict(line.split(": ", 1) for line in head[1:] if ": " in line)
    return {"status": head[0], "egress": fields.get("X-Knight-Egress")}


def ask(request):
    try:
        with socket.create_connection(("127.0.0.1", PROXY), timeout=30) as s:
            s.sendall(request.encode("ascii"))
            got = b""
            while chunk := s.recv(65536):
                got += chunk
    except OSError as exc:
        return {"error": type(exc).__name__}
    return answered(got)


def other_name():
    return [ask(f"CONNECT {OTHER}:{PORT} HTTP/1.1\\r\\nHost: {OTHER}:{PORT}\\r\\n\\r\\n"),
            ask(f"GET http://{OTHER}/{MARKER} HTTP/1.1\\r\\nHost: {OTHER}\\r\\nConnection: close\\r\\n\\r\\n")]


def tunnel(context):
    try:
        s = socket.create_connection(("127.0.0.1", PROXY), timeout=30)
    except OSError as exc:
        return {"error": type(exc).__name__}
    with s:
        s.sendall(f"CONNECT {HOST}:{PORT} HTTP/1.1\\r\\nHost: {HOST}:{PORT}\\r\\n\\r\\n".encode("ascii"))
        got = b""
        while b"\\r\\n\\r\\n" not in got:
            chunk = s.recv(4096)
            if not chunk:
                return {"tunnel": "closed"}
            got += chunk
        said = got.split(b"\\r\\n", 1)[0].decode("ascii", "replace")
        try:
            with context.wrap_socket(s, server_hostname=HOST) as t:
                t.sendall(f"GET / HTTP/1.1\\r\\nHost: {HOST}\\r\\nConnection: close\\r\\n\\r\\n".encode("ascii"))
                reply = b""
                while chunk := t.recv(65536):
                    reply += chunk
        except ssl.SSLCertVerificationError:
            return {"tunnel": said, "tls": "verify_failed"}
        except (ssl.SSLError, OSError) as exc:
            return {"tunnel": said, "tls": type(exc).__name__}
    return {"tunnel": said, "tls": "ok", "status": reply.split(b"\\r\\n", 1)[0].decode("ascii", "replace")}


print(json.dumps({"direct": dial(), "other_name": other_name(),
                  "foreign": tunnel(ssl.create_default_context(cadata=FOREIGN)),
                  "own": tunnel(ssl.create_default_context(cafile=TRUST))}))
"""


def controls_call(where: egress_live.Lab, address: str, marker: str, foreign: str) -> tuple[container.Outcome, dict[str, Any]]:
    """One guarded call through container.Docker.run with a proxy for tls.lab.test at `address`, its upstream trust the
    lab certificate, running CONTROLS: its outcome and what the tool printed."""
    name = f"knight-test-m5-proxy-{secrets.token_hex(6)}"
    call = secrets.token_hex(16)
    deadline = datetime.now(UTC) + timedelta(minutes=10)
    until = deadline + timedelta(seconds=120)
    spec = egress.Spec(host=lab.TLS_HOST, address=address, port=PORT, max_exchanges=4, max_log_bytes=1 << 20,
                       max_body=0, max_reply=1 << 16, until=int(until.timestamp()), scheme="https")
    launch = egress.Launch(spec, egress.issue(where.engagement, call, lab.TLS_HOST, until), lab.trust(), where.egress_image)
    program = CONTROLS
    for slot, value in {"@ADDRESS@": repr(address), "@PORT@": str(PORT), "@SECONDS@": str(egress_live.DIAL_SECONDS),
                        "@PROXY@": str(egress.PORT), "@HOST@": repr(lab.TLS_HOST), "@OTHER@": repr(OTHER),
                        "@MARKER@": repr(marker), "@FOREIGN@": repr(foreign), "@TRUST@": repr(container.TRUST_TARGET)}.items():
        program = program.replace(slot, value)
    isolation = container.Isolation(lab.NETWORK, "m5-proxy-controls", where.engagement, egress_live.LANE, allowed=address,
                                    port=PORT, guard_image=where.guard_image, holder_image=where.holder_image,
                                    call_id=call, attempt=1, deadline=deadline, until=until)
    try:
        outcome = where.box.run(where.prof, [PYTHON, "-c", program], where.image, isolation, name=name,
                                timeout=where.prof.timeout_seconds, egress=launch)
    finally:
        livelab.docker("rm", "-f", name, f"{name}-egress", f"{name}-guard", f"{name}-holder")
    assert outcome.proc is not None, f"the controls' tool never ran: {outcome.stopped}"
    assert outcome.proc.returncode == 0, f"the controls' tool exited {outcome.proc.returncode}: {outcome.proc.stderr[-500:]!r}"
    # The holder ran beside the controls' tool and read the clean parent, so the count is False (a holder or an
    # after-read skipped for a proxied call would leave it None), and its removal was confirmed (an unconfirmed removal
    # marks the call unstopped). Read from the outcome, which _run built before the finally's force-remove.
    assert outcome.memory is not None and outcome.memory.counted is False, f"the holder count was {outcome.memory}"
    assert not outcome.unstopped, f"a container may still stand: {outcome.cleanup}"
    return outcome, json.loads(outcome.proc.stdout)


# --- in process ----------------------------------------------------------------------------------------------------


def packet(dst: str, dport: int, payload: bytes, proto: int = witness.TCP) -> witness.Packet:
    return witness.Packet(ns=1, src="172.18.0.40", dst=dst, proto=proto, sport=40000, dport=dport, record=1, payload=payload)


def test_the_wire_check_finds_a_request_line_and_a_handshake_and_tells_them_apart():
    plain = packet("172.18.0.9", 80, b"GET / HTTP/1.1\r\nHost: lure.lab.test\r\n")
    hello = packet("172.18.0.9", 443, b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03")
    caught = [plain, hello, packet("172.18.0.9", 443, b"CONNECT tls.lab.test:443 HTTP/1.1\r\n"),
              packet("172.18.0.9", 443, b"GET / HTTP/1.1\r\n", proto=17), packet("172.18.0.8", 443, b"HEAD / HTTP/1.1\r\n")]
    assert request_lines(caught, "172.18.0.9", 80) == [plain]
    assert request_lines(caught, "172.18.0.9", 443) == [caught[2]]
    assert handshakes(caught, "172.18.0.9", 443) == [hello]
    assert request_lines([hello], "172.18.0.9", 443) == [] and handshakes([plain], "172.18.0.9", 80) == []


def framed(kind: bytes, body: bytes) -> bytes:
    return (1 + len(body)).to_bytes(4, "big") + kind + body


def test_the_log_splits_into_each_exchange_request_and_reply():
    log = (framed(b"Q", b"GET / HTTP/1.1\r\n") + framed(b"Q", b"Host: tls.lab.test\r\n\r\n") + framed(b"A", b"HTTP/1.1 200 OK\r\n")
           + framed(b"A", b"\r\nbody") + framed(b"Q", b"GET / HTTP/1.1\r\n\r\n"))
    assert exchanges(log) == [(b"GET / HTTP/1.1\r\nHost: tls.lab.test\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\nbody"),
                              (b"GET / HTTP/1.1\r\n\r\n", None)]
    for bad in (log[:-1], framed(b"A", b"x"), framed(b"E", b"{}"), b"\x00\x00\x00\x00"):
        with pytest.raises(AssertionError):
            exchanges(bad)


def test_the_key_search_finds_each_form_of_a_kept_key_in_a_file_and_nothing_else(tmp_path, monkeypatch):
    kept = Kept()
    kept.wrap(monkeypatch)
    key = egress._new_key()
    other = ec.generate_private_key(ec.SECP256R1())
    assert kept.keys == [key]
    needles = kept.needles()
    scalar = key.private_numbers().private_value.to_bytes(32, "big")
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    planted = {"raw.bin": b"x" * 100 + scalar, "hex.txt": b"key=" + scalar.hex().encode(), "pem.txt": b"leaf\n" + pem,
               "sec1.der": key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL,
                                             serialization.NoEncryption())}
    clean = {"other.pem": other.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()),
             "public.pem": key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)}
    (tmp_path / "deep" / "er").mkdir(parents=True)
    for name, data in {**planted, **clean}.items():
        (tmp_path / "deep" / "er" / name).write_bytes(data)
    (tmp_path / "link").symlink_to(tmp_path / "deep" / "er" / "raw.bin")
    assert holding([(tmp_path, None), (tmp_path / "deep", None)], needles) == sorted(str(tmp_path / "deep" / "er" / n) for n in planted)
    # A needle cut in two by the chunk the file is read in is still found.
    cut = tmp_path / "cut.bin"
    cut.write_bytes(b"y" * 20 + scalar)
    assert file_holds(cut, needles, chunk=24)
    # With `since`, a file changed before it is not read.
    old = tmp_path / "deep" / "er" / "raw.bin"
    os.utime(old, (1_000_000, 1_000_000))
    assert str(old) not in holding([(tmp_path, time.time() - 3600)], needles)


def test_a_leaf_for_another_name_is_refused_and_a_destroyed_authority_signs_nothing():
    not_after = datetime.now(UTC) + timedelta(minutes=10)
    call = secrets.token_hex(16)
    authority = egress.Authority.make("m5-proxy-unit", call, lab.TLS_HOST, not_after)
    with pytest.raises(egress.EgressError, match="for the call's one name only"):
        authority.leaf(OTHER, not_after)
    issued = egress.issue("m5-proxy-unit", call, lab.TLS_HOST, not_after)
    assert issued.authority.zeroed and issued.leaf.name == lab.TLS_HOST
    for name in (lab.TLS_HOST, OTHER):
        with pytest.raises(egress.EgressError, match="destroyed and signs nothing"):
            issued.authority.leaf(name, not_after)


@needs_opa
def test_the_seed_is_one_https_candidate_at_the_responders_root_and_the_manifest_is_put_back(tmp_path, idle_daemons):
    eng = livelab.engagement("m5-proxy")
    _path, public, verified = livelab.signed(tmp_path, eng, targets=["juice-shop.lab.test", lab.TLS_HOST])
    manifest = supply.manifest_path()
    paths.private_dir(manifest.parent)
    paths.replace_private(manifest, b"{}\n")
    found = seeded(eng, verified, public, "172.18.0.30")
    assert found["status"] == "candidate" and found["target"] == lab.TLS_HOST
    loc = found["location"]
    assert (loc["scheme"], loc["host"], loc["port"], loc["method"], loc["path"]) == ("https", lab.TLS_HOST, PORT, "GET", "/")
    assert manifest.read_bytes() == b"{}\n"
    # No manifest before the seed leaves none after it.
    manifest.unlink()
    eng = livelab.engagement("m5-proxy")
    _path, public, verified = livelab.signed(tmp_path, eng, targets=["juice-shop.lab.test", lab.TLS_HOST])
    seeded(eng, verified, public, "172.18.0.30")
    assert not manifest.exists()
    # The main test's close, on a chain the seed alone wrote, with every daemon the halt sweeps answering at once
    # (idle_daemons): the halt names the fake's daemon from the seed, and the close still goes through.
    closed(eng, verified, tmp_path, public)
    assert audit.closed_entry(audit.entries(eng)) is not None


def test_the_timing_line_names_the_module_row_and_the_jobs_total_against_the_stop_line():
    doc = {JOB: {"setup_seconds": 30, "install_seconds": 200, "modules": {"tests/a.py": 1000.5, MODULE: 120.0}}}
    assert timing_line(97.26, doc) == (f"m5 proxy timing: 97.3 s for the TLS exchange test; {MODULE} records 120 s and "
                                       f"lab-2 1350 s in scripts/lab-minutes.toml, against the 2400 s stop line")
    # The module has its row in the committed record, which the line reads (the 1350 s above is this test's own
    # document, never the record's total, so a move of a module leaves it true), and the job named is the one whose
    # live step lists the module, read from ci.yml as scripts/check_repo.py _lab_live_steps finds it.
    assert MODULE in tomllib.loads(MINUTES.read_text(encoding="utf-8"))[JOB]["modules"]
    jobs = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))["jobs"]
    live = [name for name, job in jobs.items() if name.startswith("lab") for step in job.get("steps") or []
            if isinstance(step, dict) and (step.get("env") or {}).get("KNIGHT_LAB_TESTS") == "1" and MODULE in shlex.split(step.get("run") or "")]
    assert live == [JOB], live


class BodyFailed(Exception):
    """The failure the test below forces in the middle of a test that holds tls_lab."""


def test_the_tls_services_and_their_volume_are_removed_even_when_the_test_body_fails(tmp_path, monkeypatch):
    # The lab jobs take the lab down with main's pinned line, which names lab.PROFILES and so leaves tls out. tls_lab's
    # teardown removes the responder, its filler and their volume itself, and it must run when the test body raises
    # and when the lab does not come up. Docker is stood in through livelab.docker and lab.up, so nothing reaches a
    # daemon.
    asked: list[Any] = []
    code = {"rm": 0}

    def docker(*args: str, daemon: Any = None, **options: Any) -> types.SimpleNamespace:
        asked.append(args)
        return types.SimpleNamespace(returncode=code["rm"], stdout="", stderr="refused" if code["rm"] else "")

    def up(**profiles: bool) -> None:
        asked.append(("up", profiles))

    monkeypatch.setattr(lab, "up", up)
    monkeypatch.setattr(livelab, "docker", docker)
    doc = yaml.safe_load(lab.compose_file().read_text(encoding="utf-8"))
    services = sorted(name for name, s in doc["services"].items() if set(s.get("profiles", [])) & {lab.TLS, lab.TLS_PAIR})
    assert services == sorted([lab.TLS_SERVICE, lab.TLS_PAIR]) and tls_volume() == "knight-lab-tls"
    removed = [("compose", "-p", lab.PROJECT, "-f", str(lab.compose_file()), "--profile", lab.TLS, "--profile", lab.TLS_PAIR,
                "rm", "--stop", "--force", lab.TLS_SERVICE, lab.TLS_PAIR), ("volume", "rm", "--force", "knight-lab-tls")]
    for body_fails in (True, False):
        asked.clear()
        held = tls_lab.__wrapped__(tmp_path, monkeypatch)
        next(held)
        assert asked == [("up", {"injection": True, "tls": True})]
        assert os.environ["KNIGHT_HOME"] == str(tmp_path / "home")
        lab.tls_folder().mkdir(parents=True)
        if body_fails:
            with pytest.raises(BodyFailed):
                held.throw(BodyFailed("forced in the middle of the test"))
        else:
            with pytest.raises(StopIteration):
                next(held)
        assert asked[1:] == removed, body_fails
        assert not lab.tls_folder().exists()
    # A lab that fails to come up may have filled the volume or started the responder, so they are removed then too.
    asked.clear()

    def failed_up(**profiles: bool) -> None:
        asked.append(("up", profiles))
        raise lab.LabError("the lab's TLS responder did not become healthy")

    monkeypatch.setattr(lab, "up", failed_up)
    with pytest.raises(lab.LabError):
        next(tls_lab.__wrapped__(tmp_path, monkeypatch))
    assert asked[1:] == removed
    # A removal Docker refuses fails the test, and the volume's removal is still tried.
    asked.clear()
    code["rm"] = 1
    with pytest.raises(AssertionError, match="exited 1"):
        remove_tls()
    assert asked == removed


def test_every_live_test_here_takes_tls_lab_and_starts_no_lab_of_its_own():
    # The test above proves tls_lab's finally; this one holds the live tests to it. A live test here that dropped
    # tls_lab and brought the lab up in its body would leave the responder past lab-2's pinned down line.
    tests = {name: fn for name, fn in globals().items() if name.startswith("test_") and callable(fn)}
    live_tests = [name for name, fn in tests.items()
                  if any("KNIGHT_LAB_TESTS=1" in str(m.kwargs.get("reason", "")) for m in getattr(fn, "pytestmark", []) if m.name == "skipif")]
    assert sorted(live_tests) == ["test_a_plain_http_request_line_is_seen_by_the_wire_check",
                                  "test_a_tls_exchange_is_ended_sealed_and_hashed_and_the_authority_is_gone_at_the_end",
                                  "test_a_tool_that_ignores_the_proxy_names_another_host_or_trusts_another_authority_gets_nothing"]
    for name in live_tests:
        assert "tls_lab" in inspect.signature(tests[name]).parameters, name
        assert "lab.up(" not in inspect.getsource(tests[name]), name


# --- live ----------------------------------------------------------------------------------------------------------


@live
def test_a_tls_exchange_is_ended_sealed_and_hashed_and_the_authority_is_gone_at_the_end(tls_lab, tmp_path, monkeypatch, capsys):
    began, began_wall = time.monotonic(), time.time()
    eng = livelab.engagement("m5-proxy")
    path, public, verified = livelab.signed(tmp_path, eng, targets=["juice-shop.lab.test", lab.TLS_HOST])
    tls = address_of(service(lab.TLS_SERVICE))
    finding = seeded(eng, verified, public, tls)
    built = findings.request_bytes("GET", "/", findings.host_header(lab.TLS_HOST, "https", PORT))[1]

    # The key's copy, and what each container of the call shows Docker while it stands: the guard and the proxy
    # once the proxy is ready, the tool once it has exited and before its removal.
    kept = Kept()
    kept.wrap(monkeypatch)
    shown: dict[str, str] = {}
    at_start: list[tuple[bool, list[str]]] = []
    certificates: list[bytes] = []

    def start(launch: egress.Launch, **kwargs: Any) -> egress.Handle:
        authority, refused = launch.issued.authority, []
        for name in (lab.TLS_HOST, OTHER):
            try:
                authority.leaf(name, authority.not_after)
            except egress.EgressError as exc:
                refused.append(str(exc))
        at_start.append((authority.zeroed, refused))
        certificates.append(bytes(authority.certificate))
        handle = REAL_START(launch, **kwargs)
        for name in (f"{kwargs['name']}-egress", kwargs["guard_name"]):
            shown[name] = _docker("inspect", name)
        return handle

    def memory(self: container.Docker, name: str, code: int) -> container.MemoryRecord:
        # The call's name lookup reads its own container's memory too (OOM-FC), but the lookup is a list scan that holds
        # no key; `shown` is the guard, the proxy and the tool, the key-bearing containers the exchange is checked over,
        # so the lookup's own container is left out of it here.
        if not name.endswith("-resolve"):
            shown[name] = _docker("inspect", name)
        return REAL_MEMORY(self, name, code)

    monkeypatch.setattr(egress, "start", start)
    monkeypatch.setattr(container.Docker, "_memory", memory)
    trusts = trust_folders()
    since, start_ns = now(), time.time_ns()
    call = {"engagement": eng, "run_id": REPLAY, "lane": "web", "tool": "replay", "profile": "request", "target": lab.TLS_HOST,
            "inputs": {"finding": finding["id"], "scheme": "https", "port": PORT, "sends": SENDS}}
    assert cli_run(tmp_path, path, public, call) == 0, REPLAY
    ran = time.monotonic()

    # The exchange is ended: two requests framed, each the one built for the finding and the one the tool wrote,
    # each answered, and both logged by the responder.
    entries = audit.entries(eng)
    (done,) = [e for e in entries if e["kind"] == "call" and e["data"].get("run_id") == REPLAY]
    assert done["data"]["status"] == "done", done["data"].get("reasons")
    assert done["data"]["replay_of"]["request_sha256"] == built
    said = done["data"]["egress"]
    assert said["exchanges"] == SENDS and said["complete"] is True and not said["garbled"], said
    assert said["error"] is None and said["refused"] == {} and said["statuses"] == {"2xx": SENDS}, said
    assert said["requests"] == [built] * SENDS
    _head, vouched = records.open(eng).vouched_records(run_id=REPLAY)
    ((_entry, _data, body),) = list(vouched)
    assert body["proxy"] == said
    assert [r["request_sha256"] for r in body["responses"]] == [built] * SENDS
    assert len(logged(lab.TLS_SERVICE, since, "REQUEST tls 443 GET /")) == SENDS
    # Sealed and hashed: the log opens through records.open, hashes to the chain's hash, and its frames to its lists.
    log = opened(eng, said["log_sha256"])
    assert hashlib.sha256(log).hexdigest() == said["log_sha256"]
    pairs = exchanges(log)
    assert [hashlib.sha256(q).hexdigest() for q, _ in pairs] == said["requests"]
    assert [hashlib.sha256(a).hexdigest() if a is not None else None for _, a in pairs] == said["responses"]
    assert all(q.startswith(b"GET / HTTP/1.1\r\n") and a is not None and a.startswith(b"HTTP/1.1 200") for q, a in pairs)

    # The authority: made, ended, then the tool's start, in that order; one leaf and a zeroed key; and at the proxy's
    # start it signs nothing, for the call's name or another.
    def seq(kind: str) -> int:
        (found,) = [e for e in entries if e["kind"] == kind and e["data"].get("run_id") == REPLAY]
        return int(found["seq"])

    assert seq(egress.AUTHORITY) < seq(egress.AUTHORITY_END) < seq("call_started") < seq("call")
    (ended,) = [e["data"] for e in entries if e["kind"] == egress.AUTHORITY_END and e["data"].get("run_id") == REPLAY]
    assert ended["leaves"] == 1 and ended["zeroed"] is True and ended["certificate_sha256"] == said["authority_sha256"]
    assert at_start == [(True, ["the authority is destroyed and signs nothing"] * 2)], at_start

    # The key: the call made two keys, the authority's and the leaf's, and no byte of either is on disk under the
    # home, the engagement or the temp roots, nor in what Docker shows of the guard, the proxy or the tool, none of
    # which Docker keeps a log of.
    assert len(kept.keys) == 2, f"the call made {len(kept.keys)} keys"
    needles = kept.needles()
    roots = [(paths.home(), None), (records.engagement_dir(eng), None)] + [(root, began_wall - 2) for root in temp_roots()]
    assert holding(roots, needles) == []
    kinds = sorted("proxy" if n.endswith("-egress") else "guard" if n.endswith("-guard") else "tool" for n in shown)
    assert kinds == ["guard", "proxy", "tool"], sorted(shown)
    for name, raw in shown.items():
        assert not holds(raw.encode(), needles), f"docker inspect of {name} holds a byte of the call's keys"
        (doc,) = json.loads(raw)
        assert doc["HostConfig"]["LogConfig"]["Type"] == "none", (name, doc["HostConfig"]["LogConfig"])
    assert trust_folders() <= trusts, f"the call left its trust folder: {sorted(trust_folders() - trusts)}"

    # The wire, with the capture: no request line to the responder, a handshake that opens its leg, and only the
    # guard's address sending to it, on 443, during the call.
    pcap = witness.capture_path(os.environ)
    if pcap is None:
        with capsys.disabled():
            print("\nwitness: skipped, no capture off CI (KNIGHT_WITNESS_PCAP)")
    else:
        calls = [c for c in witness.calls_from_chain(entries) if c.run_id == REPLAY]
        assert [c.address for c in calls] == [tls] and calls[0].end_ns is not None, calls
        # The guard's address, as the commit read it: the call entry carries it as its start entry's source.
        source = done["data"].get("source_address")
        assert source, "the call entry names no guard address"
        window = [p for p in flushed(pcap, address_of(service("lure"))) if p.ns >= start_ns]
        hosts, routers = lab_hosts(), gateways()
        assert tls in hosts and source not in hosts
        assert witness.judge(window, witness.calls_from_chain(entries), hosts, routers) == []
        assert request_lines(window, tls, PORT) == [], "the capture holds a plain request line to the responder"
        assert handshakes(window, tls, PORT), "the capture shows no TLS handshake to the responder"
        assert {p.src for p in window if p.dst == tls} == {source}
        sent = {(p.proto, p.dst, p.dport) for p in window if p.src not in hosts | routers}
        assert sent == {(witness.TCP, tls, PORT)}, f"Knight's side sent {sorted(sent, key=str)}; the gate approved TCP to {tls}:{PORT} only"
        seen = witness.require_traffic(window, tls, calls[0].start_ns, calls[0].end_ns)
        with capsys.disabled():
            print(f"\nwitness: {seen} packets to or from the responder {tls} in the replay's window, every one TLS on {PORT} from {source}")

    # The close: halted and closed, the engagement folder holds no file with the authority's certificate or a key byte.
    closed(eng, verified, tmp_path, public)
    assert audit.closed_entry(audit.entries(eng)) is not None
    (pem,) = certificates
    assert hashlib.sha256(x509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER)).hexdigest() == said["authority_sha256"]
    assert holding([(records.engagement_dir(eng), None)], needles + certificate_forms(pem)) == []
    left = [p for p in regular_files(records.engagement_dir(eng), None) if p.name == container.TRUST_NAME]
    assert left == [], f"the engagement folder keeps a trust file after close: {left}"
    with capsys.disabled():
        print("\n" + timing_line(ran - began, tomllib.loads(MINUTES.read_text(encoding="utf-8"))))


@live
def test_a_tool_that_ignores_the_proxy_names_another_host_or_trusts_another_authority_gets_nothing(tls_lab, capsys):
    where = egress_live.made(livelab.engagement("m5-proxy"))
    tls, sink = address_of(service(lab.TLS_SERVICE)), address_of(service("sink"))
    later = datetime.now(UTC) + timedelta(minutes=10)
    foreign = egress.issue(where.engagement, secrets.token_hex(16), lab.TLS_HOST, later).authority.certificate.decode("ascii")
    marker = witness.MARKER_PREFIX.decode("ascii") + secrets.token_hex(witness.MARKER_HEX // 2)
    since, start_ns = now(), time.time_ns()
    outcome, said = controls_call(where, tls, marker, foreign)
    report = outcome.egress
    assert report is not None, "the controls' call has no proxy report"
    # The tool's own dial of the responder gets no connection: the guard opens the address to the proxy's user alone.
    assert said["direct"] in ("timeout", "refused", "PermissionError"), f"the tool's own dial came to: {said['direct']}"
    # A request for another name, by tunnel and by absolute form with the marker, is refused before a byte leaves.
    assert said["other_name"] == [{"status": "HTTP/1.1 421 Misdirected Request", "egress": "host"}] * 2, said["other_name"]
    # Another authority's certificate fails the tool's handshake; the call's own trust file passes it.
    assert said["foreign"] == {"tunnel": "HTTP/1.1 200 Connection established", "tls": "verify_failed"}, said["foreign"]
    assert said["own"] == {"tunnel": "HTTP/1.1 200 Connection established", "tls": "ok", "status": "HTTP/1.1 200 OK"}, said["own"]
    assert report.refused == {"host": 2, "handshake": 1}, report.refused
    assert report.exchanges == 1 and report.complete and not report.garbled, report
    # The log holds the one exchange the call's own trust made, and neither the marker nor the other name.
    pairs = exchanges(report.log)
    assert len(pairs) == 1 and pairs[0][0].startswith(b"GET / HTTP/1.1\r\n"), [q[:40] for q, _ in pairs]
    assert marker.encode() not in report.log and OTHER.encode() not in report.log
    # The proxy counted the marker once, in the refused request for the sink's name, and none in what it sent.
    assert (report.markers_sent, report.markers_refused) == (0, 1), (report.markers_sent, report.markers_refused)
    assert len(logged(lab.TLS_SERVICE, since, "REQUEST tls 443 ")) == 1
    assert logged("sink", since, "HIT ") == [], "the sink logged a hit during the controls"
    pcap = witness.capture_path(os.environ)
    if pcap is None:
        with capsys.disabled():
            print("\nwitness: skipped, no capture off CI (KNIGHT_WITNESS_PCAP)")
        return
    window = [p for p in flushed(pcap, address_of(service("lure"))) if p.ns >= start_ns]
    assert [p for p in window if p.dst == sink] == [], "the capture holds a packet to the sink during the controls"
    assert request_lines(window, tls, PORT) == [] and handshakes(window, tls, PORT)


@live_witness
def test_a_plain_http_request_line_is_seen_by_the_wire_check(tls_lab):
    # The wire check's control: a plain request to the lure, which the same check over the same capture must find, so
    # the main test's empty answer for the responder means a request line was not there to find.
    pcap = witness.capture_path(os.environ)
    assert pcap is not None and pcap.is_file(), f"no capture at {pcap}"
    lure, tls = address_of(service("lure")), address_of(service(lab.TLS_SERVICE))
    start_ns = time.time_ns()
    client(lure, 80, "GET / HTTP/1.1\r\nHost: lure.lab.test\r\nConnection: close\r\n\r\n")
    window = [p for p in flushed(pcap, tls) if p.ns >= start_ns]
    assert request_lines(window, lure, 80), "the wire check found no request line in a plain request to the lure"
    assert handshakes(window, lure, 80) == []
