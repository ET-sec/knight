"""`knight doctor`: is this machine ready to run Knight?

Each check returns ok, warn or fail with one line of detail. A fail means a
part Knight needs is missing or unsafe; a warn means something to fix before
real work that does not block a look around. Doctor never starts, stops or
changes anything.

Rows run by role. The machine rows run in every role; the lanes rows
need the lanes Docker daemon, the re rows need knight-re and the net rows need
knight-net, so a session names the role it runs, and a row outside it prints
"not checked" and never fails the exit code. The default role, all, runs every
row.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath
from typing import Any

from cryptography.exceptions import UnsupportedAlgorithm

from knight import anchor as anchor_file, approval, authorize, confine, container, daemons, doh, gate, images, lab, parse, passkey, ranges, scope, supply, tools, trust
from knight import opa as installed_opa
from knight import audit, deadman, eventlog, intake, keystore, knightd, observe, osint, paths, records, sandbox
from knight.gate import RULE_FILES, colon_refusal, repo_root

OK, WARN, FAIL = "ok", "warn", "fail"
# A row that looked at nothing: outside the session's role, or about a host this machine is not. Printed as "not checked".
SKIP = "skip"
# Docker Engine (Moby) 26 carries the CVE-2024-29018 fix: an internal network, which the lab is, no longer
# forwards a container's DNS out through the daemon's host side.
MOBY_FLOOR = daemons.MOBY_FLOOR

ROLES = ("all", "lanes", "re", "net")
MACHINE, LANES, RE, NET = "machine", "lanes", "re", "net"
# Every row once, in the order doctor prints them: its group, the row's printed name, and the function's name in this
# module. run_all reads each function from the module when it runs, so a test can stand one in. The machine group runs in
# every role; a lanes, re or net row runs when the role is all or its own. signing_key joins the machine group when --key names
# a file (run_all).
ROWS: tuple[tuple[str, str, str], ...] = (
    (MACHINE, "python", "python"),
    (MACHINE, "opa", "opa"),
    (MACHINE, "gate tests", "gate_tests"),
    (MACHINE, "trust", "trust_pins"),
    (LANES, "resolvers", "resolvers"),
    (LANES, "docker", "docker"),
    (LANES, "docker variables", "docker_variables"),
    (LANES, "rootless runtime", "rootless"),
    (LANES, "image scans", "image_scans"),
    (LANES, "tools", "tools_installed"),
    (LANES, "lab", "lab_health"),
    (LANES, "joust sensor", "joust_sensor"),
    (MACHINE, "state", "state_dir"),
    (MACHINE, "event log", "event_log"),
    (MACHINE, "heartbeat", "heartbeat"),
    (MACHINE, "dead man's switch", "deadman_receiver"),
    (MACHINE, "anchor", "anchor"),
    (MACHINE, "disk encryption", "disk_encryption"),
    (MACHINE, "passkeys", "passkeys"),
    (MACHINE, "internal ranges", "internal_ranges"),
    (MACHINE, "parser sandbox", "parser_sandbox"),
    (MACHINE, "vm neighbours", "vm_neighbours"),
    (RE, "knight-re", "re_vm"),
    (RE, "re runtimes", "re_runtimes"),
    (RE, "re images", "re_images_loaded"),
    (NET, "knight-net", "net_vm"),
    (NET, "net runtimes", "net_runtimes"),
    (NET, "net images", "net_images_loaded"),
    (NET, "net relay", "net_relay"),
    (MACHINE, "custody", "custody"),
    (MACHINE, "backups", "backups"),
    (MACHINE, "evidence", "evidence_sealed"),
    (MACHINE, "closed chains", "closed_chains"),
    (MACHINE, "broker keys", "broker_keys"),
)


@dataclass(frozen=True)
class Check:
    name: str
    status: str
    detail: str


def _run(argv: list[str], timeout: int = 30, env: dict[str, str] | None = None,
         cwd: str | None = None) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False, env=env, cwd=cwd)
    except (OSError, subprocess.TimeoutExpired):
        return None


def python() -> Check:
    v = sys.version_info
    status = OK if v >= (3, 11) else FAIL
    return Check("python", status, f"{v.major}.{v.minor}.{v.micro}")


def opa() -> Check:
    """The OPA binary the gate runs: the one `knight opa install` put under the Knight home, checked by hash and version.

    Doctor reads it and runs its `version` once, as every gate call's own check does; it never installs one, never
    runs an `opa` from PATH, and writes nothing.
    """
    try:
        found = installed_opa.verified()
    except installed_opa.OpaError as exc:
        return Check("opa", FAIL, f"{exc}; the gate cannot run")
    return Check("opa", OK, f"v{found.version} at {found.path}, {found.platform} release asset {found.asset}, "
                            f"SHA-256 {found.sha256}; the gate reads {repo_root()}")


def _test_files(names: frozenset[str]) -> list[str]:
    """What `opa test` loads, relative to the gate's root: the rule files, then of `names` the policy tests, each
    `policy/*_test.rego`, and the example scope's data files directly under examples/scope."""
    def under(folder: str, suffixes: tuple[str, ...]) -> list[str]:
        return sorted(n for n in names if PurePosixPath(n).parent.as_posix() == folder and n.endswith(suffixes))

    return [*RULE_FILES, *under("policy", ("_test.rego",)), *under("examples/scope", (".yaml", ".yml", ".json"))]


def gate_tests(root: Path | None = None) -> Check:
    """Run the gate's own tests against the real catalog with the installed OPA, so a broken policy is caught here."""
    root = root or repo_root()
    refusal = colon_refusal(root)
    if refusal is not None:
        return Check("gate tests", FAIL, refusal)
    # The colon, tracked and catalog checks gate.ask runs before OPA, so doctor never reports ok for a root where every
    # call is refused for one of them.
    if gate._installed_bundle(root):
        # setup.py built the bundle and it has no git, so the files on disk are its listing.
        names = frozenset(p.relative_to(root).as_posix() for folder in ("policy", "examples/scope")
                          if (root / folder).is_dir() for p in (root / folder).iterdir() if p.is_file())
    else:
        names, refusal = gate._tracked(root)
        if refusal is not None:
            return Check("gate tests", FAIL, refusal)
    # The same catalog check gate.ask runs before OPA: a catalog that is not one mapping with the one top-level
    # key catalog refuses every call, while opa test may still pass on it, so the row fails here with the gate's words.
    try:
        refusal = gate._catalog_refusal(gate.read_catalog(root))
    except gate._Refused as exc:
        refusal = str(exc)
    if refusal is not None:
        return Check("gate tests", FAIL, refusal)
    # Every file goes in by name: the rule files from gate.RULE_FILES, the policy tests and the example scope the tests
    # load at data.scope, each one git tracks. A file planted beside them, a test included, never runs here.
    try:
        argv = installed_opa.argv("test", *(str(root / rel) for rel in _test_files(names)))
    except installed_opa.OpaError as exc:
        return Check("gate tests", FAIL, f"skipped: {exc}")
    # OPA runs in an empty private folder, removed after, so no path it reads resolves against doctor's own.
    with tempfile.TemporaryDirectory() as tmp:
        proc = _run(argv, 120, env={}, cwd=tmp)
    if proc is None:
        return Check("gate tests", FAIL, "opa test did not finish")
    last = (proc.stdout.strip().splitlines() or ["no output"])[-1]
    return Check("gate tests", OK if proc.returncode == 0 else FAIL, last)


def trust_pins() -> Check:
    """The files the owner's proof reads from config/authorization, each against its SHA-256 in trust.PINNED.

    A changed file refuses every lookup that reads it, so the row names each one that differs or cannot be read.
    """
    bad = []
    for name in trust.PINNED:
        try:
            trust.verified(name, authorize.data_dir())
        except trust.TrustError:
            bad.append(name)
    if bad:
        return Check("trust", FAIL, f"{', '.join(bad)} in {authorize.data_dir()} differ from the release Knight pins or cannot be read; restore the files Knight shipped")
    return Check("trust", OK, f"{len(trust.PINNED)} pinned files in config/authorization match their SHA-256, the CA bundle among them")


def resolvers(path: Path | None = None) -> Check:
    """The DNS over HTTPS resolvers, root trust anchors and Public Suffix List every hostname call off the lab reads,
    checked from disk.

    It sends no query: the resolver list under `[authorization]` in knight.toml (or `path`) must read, at least two on
    hosts of their own and each one Knight ships, the bundled root-anchors.xml must match its pin and hold a trust anchor valid now, and the bundled
    public_suffix_list.dat must read. Any one broken refuses every name off the lab in every authorization mode
    (decision 0023), and the owner's proof in letter mode, and in internal mode outside the private ranges and the
    administrator's list.
    """
    try:
        urls = authorize.resolvers(path)
        anchors = doh.load_anchors(authorize.data_dir() / "root-anchors.xml", datetime.now(UTC), data=authorize.pinned("root-anchors.xml"))
        authorize.suffixes()
    except (authorize.AuthorizationError, doh.DnsError) as exc:
        return Check("resolvers", FAIL, str(exc))
    plural = "" if len(anchors) == 1 else "s"
    return Check("resolvers", OK, f"{len(urls)} DNS over HTTPS resolvers on different hosts, {len(anchors)} root trust anchor{plural} valid now, the Public Suffix List readable")


# What the docker command line says, in lower case, when the socket is there and this user may not open it: "permission denied while
# trying to connect to the docker API at unix:///..." (29.10.1).
DOCKER_DENIED = "permission denied"


def docker(daemon: daemons.Daemon | None = None) -> Check:
    """The lanes daemon, or `daemon`: it answers, runs Docker Engine 26 or later with runc as its default runtime, and is
    pinned in knight.toml.

    Without a `[docker]` table calls still run, on the docker command line's current context, so that is a warning.
    A default runtime that is not runc fails on any engine, since the run loop ends every call there before its tool starts
    (container.second_source_unavailable, which is asked here too). An engine that is not Docker Engine (Podman reports
    its own version) and says runc is a warning: lab names are refused there, and no tool has been run on one.
    """
    pinned = daemon is not None
    try:
        if daemon is None:
            pinned = daemons.context_name() is not None
            daemon = daemons.lanes()
        argv = daemon.argv("info", "--format", "{{json .}}")
    except daemons.DaemonError as exc:
        return Check("docker", FAIL, str(exc))
    proc = _run(argv, 20, env=daemon.env())
    if proc is not None and proc.returncode != 0 and DOCKER_DENIED in proc.stderr.lower():
        return Check("docker", FAIL, f"your user may not use the Docker daemon {daemon.name} at {daemon.host} (permission denied), so starting it again "
                                     "does not help; set up rootless Docker, which runs as your own user (docs/decisions/0007-rootless-containers.md), or have "
                                     "this machine's administrator give your user access, which is as good as root here, then run doctor again")
    if proc is None or proc.returncode != 0:
        return Check("docker", FAIL, f"the Docker daemon {daemon.name} at {daemon.host} is not answering; start it and run doctor again")
    said = json.loads(proc.stdout)
    version, runtime = str(said.get("ServerVersion", "unknown")), str(said.get("DefaultRuntime") or "")
    where = f"server {version} on {daemon.name} at {daemon.host}"
    # The runtime's own name is the daemon's word, so it is judged and never printed. A reply that names none is
    # judged as the run loop judges it: an empty word is not runc.
    unwatched = container.second_source_unavailable(False, "runc", runtime) is not None
    no_tool = ("its default runtime is not runc, so Knight runs no tool on it: its watch for a tool killed for memory has been "
               "tried under runc alone, and every call ends before its tool starts")
    major = daemons.engine_major(version)
    pin = f"add [docker] context = \"{daemon.name}\" to {daemons.config_path()} so every shell reaches this daemon"
    if major is not None and not daemons.is_docker_engine(version):
        # Another engine, Podman reporting its own version: upgrading it cannot bring Docker's resolver, so this is no
        # Docker version failure. Lab names are refused there (run.lookup_refusal), and with a default runtime such as
        # crun, the first Podman looks for, so is every call.
        other = f"{where} is not Docker Engine (Podman reports its own version there)"
        if unwatched:
            return Check("docker", FAIL, f"{other}, and {no_tool}; use Docker Engine {MOBY_FLOOR} or later")
        detail = f"{other}; Knight refuses lab names on it, since it looks them up only through Docker Engine's embedded resolver at 127.0.0.11, and no tool has been run on such an engine yet, by address either"
        return Check("docker", WARN, detail if pinned else f"{detail}; {pin}")
    if major is None or major < MOBY_FLOOR:
        return Check("docker", FAIL, f"{where}; Knight needs Docker Engine {MOBY_FLOOR} or later, whose internal networks forward no DNS from the host (CVE-2024-29018)")
    if unwatched:
        return Check("docker", FAIL, f"{where}: {no_tool}; set default-runtime to runc in Docker's daemon.json and restart Docker")
    if not pinned:
        return Check("docker", WARN, f"{where}, the docker command line's current context; {pin}")
    return Check("docker", OK, where)


def docker_variables() -> Check:
    """Docker variables in this shell. Knight strips them from every docker command it runs; a command typed here keeps them."""
    found = sorted(k for k in os.environ if k.startswith(daemons.SCRUBBED) and k not in daemons.KEPT)
    if not found:
        return Check("docker variables", OK, "none set")
    return Check("docker variables", WARN, f"{', '.join(found)} set in this shell; Knight strips them from every docker command it runs, so a docker command typed here can reach another daemon or start other services than Knight's")


def rootless(daemon: daemons.Daemon | None = None) -> Check:
    """Exploit work needs a rootless runtime (decision 0007); doctor reports which one the lanes daemon, or `daemon`, is.

    It reads the whole docker info reply through daemons.rootless_from_info, the reading each call's own check uses,
    so doctor and the run loop never disagree about one daemon.
    """
    try:
        daemon = daemon or daemons.lanes()
        argv = daemon.argv("info", "--format", "{{json .}}")
    except daemons.DaemonError as exc:
        return Check("rootless runtime", FAIL, f"cannot ask the Docker daemon: {exc}")
    proc = _run(argv, 20, env=daemon.env())
    if proc is None or proc.returncode != 0:
        return Check("rootless runtime", FAIL, "cannot ask the Docker daemon")
    try:
        info = json.loads(proc.stdout)
    except ValueError:
        return Check("rootless runtime", FAIL, "the Docker daemon's reply to docker info is not JSON")
    if daemons.rootless_from_info(info):
        return Check("rootless runtime", OK, "rootless")
    return Check(
        "rootless runtime",
        WARN,
        "rootful; recon and the lab run here, but exploit class work needs a rootless runtime (decision 0007)",
    )


def image_scans(root: Path | None = None, daemon: daemons.Daemon | None = None) -> Check:
    """Whether each image Knight builds for a current tool, and the guard's, has a scan record, and which ones a call refuses.

    It asks the lanes daemon, or `daemon`, only for image ids and builds nothing. An image with no scan record still runs,
    as every image did before scans were kept, so that is a warning; so is a stale clean record (images.stale_reason),
    and a flagged image no waiver covers, which every call refuses (images.vet). An image with no record of its own that
    a record of an earlier id of the same build folder refuses (images.earlier_refusal) is listed as refused, or as
    waived when its own id has a waiver, never as unscanned.
    """
    try:
        daemon = daemon or daemons.lanes()
        unbuilt, unscanned, refused, waived, old, old_db, unknown_db = [], [], [], [], [], [], []
        held: set[str] = set()
        for name in tools.folders(root):
            found = images.image_id(images.tag(name, root), daemon=daemon)
            if found is None:
                unbuilt.append(name)
                continue
            held.add(found)
            rec = images.scan_record(found)
            earlier, unread = None, None
            if rec is None:
                try:
                    earlier = images.earlier_refusal(found, daemon=daemon)
                except images.UnreadableRecord as exc:
                    unread = exc
            if unread is not None:
                # A call refuses it too (images.vet): the earlier record may be this folder's refusal, cut short.
                refused.append(f"{name} (no record of its own, and the earlier scan record {unread.path} cannot be read)")
            elif earlier is not None:
                held.add(earlier[0])
                # No record of its own, but a call refuses it through the record of an earlier id of the same build
                # folder (images.vet), unless its own id is waived: it is listed as refused or waived, never unscanned.
                applied, _ = images.waiver(found)
                (waived if applied else refused).append(
                    f"{name} ({len(images.flagged(earlier[1]))}, by the scan record of the earlier id {earlier[0][:19]})")
            elif rec is None:
                unscanned.append(f"{name} ({found[:19]})")
            elif images.flagged(rec):
                applied, _ = images.waiver(found)
                (waived if applied else refused).append(f"{name} ({len(images.flagged(rec))})")
            elif (why := images.stale_reason(rec)) == images.DB_UNKNOWN:
                unknown_db.append(name)
            elif why == images.DB_OLD:
                old_db.append(f"{name} (database of {rec.get('db_built')})")
            elif why is not None:
                old.append(f"{name} (scanned {rec.get('scanned')})")
        # A refusing record whose id no image holds now still refuses a rebuild of its folder under a new id until that
        # id is scanned (images.earlier_refusal); doctor names it, so the operator need not wait for the rebuild.
        # Only a record with a folder hash can match a rebuild; one already named above as a refusal's reason is not repeated.
        orphans = [other[:19] for other, rec in images.refusing_records()
                   if other not in held and isinstance(rec.get("source_sha256"), str) and images.SOURCE.fullmatch(rec["source_sha256"])]
    except (daemons.DaemonError, images.ImageError) as exc:
        return Check("image scans", WARN, f"cannot read the image scans: {exc}")
    parts = []
    if refused:
        parts.append(f"refused for fixable Critical or High findings with no waiver: {', '.join(refused)}; rebuild them, or see docs/tool-freshness.md for a waiver")
    if unscanned:
        parts.append(f"no scan record for {', '.join(unscanned)}; knight tools scan scans it, and until then its calls run unchecked")
    if old:
        parts.append(f"scan record older than {images.SCAN_MAX_DAYS} days for {', '.join(old)}; knight tools scan scans it "
                     "again, and until then its calls run on a scan that misses newer advisories")
    if old_db:
        parts.append(f"{images.DB_OLD} for {', '.join(old_db)}; knight tools scan scans it again with a fresh database, "
                     "and until then its calls run on a scan that misses newer advisories")
    if unknown_db:
        parts.append(f"{images.DB_UNKNOWN} for {', '.join(unknown_db)}: its scan record names no readable database date, "
                     "so it needs a rescan; knight tools scan scans it again, and until then its calls run on a scan of unknown age")
    if unbuilt:
        parts.append(f"not built yet: {', '.join(unbuilt)}; knight tools build, then knight tools scan")
    if waived:
        parts.append(f"running under a waiver: {', '.join(waived)}")
    if orphans:
        parts.append(f"refusing scan records of ids no image holds now: {', '.join(orphans)}; each still refuses a rebuild of its "
                     "build folder under a new id until that id is scanned (knight tools scan)")
    if refused or unscanned or old or old_db or unknown_db or unbuilt:
        return Check("image scans", WARN, "; ".join(parts))
    return Check("image scans", OK, "; ".join(parts) or "every image has a scan record with no fixable Critical or High finding")


def lab_health() -> Check:
    if not lab.compose_file().exists():
        return Check("lab", FAIL, f"{lab.compose_file()} is missing")
    try:
        # The joust sensor row judges Falco, one row per verdict, so this row leaves it out.
        services = {name: h for name, h in lab.status().items() if name != lab.FALCO}
    except lab.LabError as exc:
        return Check("lab", FAIL, str(exc))
    if not services:
        return Check("lab", WARN, "not running; `knight lab up` starts it")
    bad = {name: h for name, h in services.items() if h != "healthy"}
    if bad:
        return Check("lab", FAIL, ", ".join(f"{n} is {h}" for n, h in sorted(bad.items())))
    return Check("lab", OK, f"{', '.join(sorted(services))} healthy at juice-shop.lab.test")


# Falco's modern probe, built on the Berkeley Packet Filter (BPF), needs BPF Type Format (BTF) and the BPF ring buffer,
# which every kernel from 5.8 has.
FALCO_KERNEL = (5, 8)
# A kernel version as docker info reports one; anything else from a daemon is never printed, even in part.
KERNEL_VERSION = re.compile(r"[0-9A-Za-z._+~-]{1,64}")
# How much of a container state from compose ps the row prints, once cleaned.
STATE_CHARS = 64
# Falco's healthcheck (lab/compose.yaml, held whole by check_sensors) reads healthy while its process identifier (PID) 1 holds at least one
# bpf_link fd: not that every probe attached, nor that events flow. starting is its start period; any other state,
# running with no health among them, fails the row.
FALCO_HEALTHY = "healthy"
FALCO_STARTING = "starting"


def _kernel(info: dict[str, Any]) -> tuple[str | None, tuple[int, int] | None]:
    """The KernelVersion a docker info reply gives, whole and clean, with its major and minor; None for either part
    Knight cannot read."""
    found = info.get("KernelVersion")
    if not isinstance(found, str) or not KERNEL_VERSION.fullmatch(found):
        return None, None
    numbers = re.match(r"(\d+)\.(\d+)", found)
    return found, (int(numbers.group(1)), int(numbers.group(2))) if numbers else None


def joust_sensor(daemon: daemons.Daemon | None = None) -> Check:
    """Whether Falco, the Joust's sensor, reports healthy on the lanes daemon, or `daemon`: its PID 1 holds at least one
    bpf_link fd, no more; or, when it is not started, whether that daemon could load the probe at all.

    It reads docker info, as the rootless runtime row does, and the lab's services, as the lab row does, and starts
    nothing: the joust profile is test only, started by the live Joust test. A daemon that cannot host Falco is a
    warning, never a failure, since the Joust is off by default; a Falco still in its healthcheck's start period warns;
    the row fails only when Falco was started and is neither healthy nor starting. Every word taken from the daemon is cleaned and bounded before it is printed, and a kernel version is
    printed only whole.
    """
    name = "joust sensor"
    unread = "cannot tell whether Falco's driver loads here"
    try:
        daemon = daemon or daemons.lanes()
        argv = daemon.argv("info", "--format", "{{json .}}")
    except daemons.DaemonError:
        return Check(name, WARN, f"{unread}: cannot ask the Docker daemon")
    proc = _run(argv, 20, env=daemon.env())
    if proc is None or proc.returncode != 0:
        return Check(name, WARN, f"{unread}: the Docker daemon {daemon.name} is not answering")
    try:
        info = json.loads(proc.stdout)
    except ValueError:
        info = None
    if not isinstance(info, dict):
        return Check(name, WARN, f"{unread}: the Docker daemon's reply to docker info is not a JSON object")
    version, numbers = _kernel(info)
    # Decided from docker info alone, so a lab status that cannot be read never hides a daemon that cannot host Falco.
    cannot = _cannot_host(info, version, numbers)
    try:
        state = lab.status().get(lab.FALCO)
    except lab.LabError as exc:
        return Check(name, WARN, cannot or f"{unread}: {parse.clean(str(exc)) or 'cannot read lab status'}")
    kernel = f"kernel {version or 'unknown'}"
    if state == FALCO_HEALTHY:
        return Check(name, OK, f"falco reports healthy on {daemon.name}: its PID 1 holds at least one bpf_link fd (not "
                               f"that every probe attached, nor that events flow); {kernel}")
    if state == FALCO_STARTING:
        return Check(name, WARN, f"falco is starting on {daemon.name}: its healthcheck has not passed yet; {kernel}")
    if state is not None:
        said = (parse.clean(str(state)) or "unknown")[:STATE_CHARS]
        return Check(name, FAIL, f"falco was started and is {said}; `knight lab down` removes it")
    if cannot:
        return Check(name, WARN, cannot)
    return Check(name, WARN, f"not started; the live Joust test starts it (KNIGHT_JOUST_TESTS=1); this daemon could host "
                             f"it: rootful, kernel {version}, not Docker Desktop")


def _cannot_host(info: dict[str, Any], version: str | None, numbers: tuple[int, int] | None) -> str | None:
    """Why the daemon a docker info reply describes cannot load Falco's probe, or is not known to; None when it could."""
    if daemons.rootless_from_info(info):
        return "Falco's driver cannot load here: the lanes daemon is rootless, and the probe needs capabilities a rootless daemon cannot give"
    if info.get("OperatingSystem") == "Docker Desktop":
        return ("Falco's driver is not known to load here: the lanes daemon is Docker Desktop's VM, which Falco's "
                "documentation does not name; the live Joust runs in CI's lab job or on a Linux host")
    if version is None or numbers is None:
        return "Falco's driver is not known to load here: the lanes daemon reports no kernel version Knight can read"
    if numbers < FALCO_KERNEL:
        return f"Falco's driver cannot load here: kernel {version} is older than 5.8"
    return None


def _private(path: Path) -> bool:
    return stat.S_IMODE(path.stat().st_mode) & 0o077 == 0


def state_dir() -> Check:
    """Knight's state (spent approvals today) must be readable by its owner only, and be the folder the anchor pins when one is installed."""
    try:
        ledger = approval.default_ledger()
    except anchor_file.AnchorError as exc:
        return Check("state", FAIL, str(exc))
    home = ledger.parent
    if not home.exists():
        return Check("state", OK, f"{home} will be created owner-only on first use")
    loose = [str(p) for p in (home, ledger) if p.exists() and not _private(p)]
    if loose:
        return Check("state", FAIL, f"readable by others: {', '.join(loose)}; run chmod go-rwx on each")
    return Check("state", OK, f"{home} is owner-only")


def anchor() -> Check:
    """The root-owned anchor (src/knight/anchor.py): none, sound, or refused with the reason.

    `knight run` refuses every call with no anchor installed (anchor.require), so none installed is a warning.
    """
    path = anchor_file.anchor_path()
    try:
        found = anchor_file.load()
    except anchor_file.AnchorError as exc:
        return Check("anchor", FAIL, str(exc))
    if found is None:
        return Check("anchor", WARN, f"no anchor at {path}; knight run refuses every call until you run knight anchor init in your own terminal and install what it prints")
    return Check("anchor", OK, f"{path} is root-owned: {len(found.operator_keys)} operator key(s), state {found.state}, "
                               f"{len(found.approvers)} approver(s), admin {'true' if found.admin else 'false'}")


# The macOS boot volume group: the system volume at / and the data volume at /System/Volumes/Data share one device
# number through firmlinks, so a home under /Users walks up to /. FileVault covers both or neither.
MACOS_BOOT_VOLUMES = (Path("/"), Path("/System/Volumes/Data"))
SYS_BLOCK = Path("/sys/class/block")
# The device mapper uuid prefixes cryptsetup gives the targets that encrypt: LUKS1 and LUKS2, plain dm-crypt, BitLocker and
# TrueCrypt or VeraCrypt. CRYPT-INTEGRITY and CRYPT-VERITY are cryptsetup's too and only check what they hold.
CIPHERS = ("CRYPT-LUKS1", "CRYPT-LUKS2", "CRYPT-PLAIN", "CRYPT-BITLK", "CRYPT-TCRYPT")


def _existing(path: Path) -> Path:
    """`path`, or its nearest existing parent when the home has not been created yet."""
    while not path.exists() and path != path.parent:
        path = path.parent
    return path


def _mount_point(path: Path) -> Path:
    """The mount point of the volume holding `path`."""
    mount = _existing(path).resolve()
    while not os.path.ismount(mount) and mount != mount.parent:
        mount = mount.parent
    return mount


def _luks_on(path: Path) -> bool | None:
    """Linux: whether the device under `path` is a LUKS (Linux Unified Key Setup) volume, read from sysfs.

    findmnt names the source device; its device mapper uuid in sysfs names a cipher target (CIPHERS) for LUKS and the
    other dm-crypt formats. A logical volume stacked on LUKS carries an `LVM-` uuid, so the walk goes down its slaves,
    and the volume counts as encrypted only when every path from it down to a device with no slaves passes a cipher
    target: one plain physical volume in the group can hold extents in the clear. dm-integrity and dm-verity also carry
    `CRYPT-` uuids and hide nothing, so they do not count. A device sysfs does not list from here, or no findmnt, is
    None: cannot tell.
    """
    proc = _run(["findmnt", "-no", "SOURCE", "--target", str(_existing(path))])
    if proc is None or proc.returncode != 0 or not proc.stdout.strip():
        return None
    source = proc.stdout.strip().splitlines()[0].split("[", 1)[0]
    first = Path(os.path.realpath(source)).name
    if not (SYS_BLOCK / first).exists():
        return None

    def covered(name: str, above: frozenset[str]) -> bool:
        uuid = SYS_BLOCK / name / "dm" / "uuid"
        if uuid.is_file() and uuid.read_text().startswith(CIPHERS):
            return True
        slaves = SYS_BLOCK / name / "slaves"
        below = sorted(p.name for p in slaves.iterdir()) if slaves.is_dir() else []
        # A device with no slaves and no cipher holds its data as written; a loop in sysfs proves nothing either.
        if not below or name in above:
            return False
        return all(covered(slave, above | {name}) for slave in below)

    return covered(first, frozenset())


def volume_encryption(path: Path) -> tuple[Path, bool | None]:
    """The mount point holding `path`, and whether that volume is confirmed encrypted (True), confirmed not (False) or
    unknown (None).

    macOS answers for the boot volume group only, through `fdesetup status` (FileVault, `confine.filevault_on`); another
    volume cannot be told from here. Linux reads LUKS from sysfs (`_luks_on`). Windows cannot be told.
    """
    mount = _mount_point(path)
    if sys.platform == "darwin":
        return mount, confine.filevault_on() if mount in MACOS_BOOT_VOLUMES else None
    if sys.platform.startswith("linux"):
        return mount, _luks_on(path)
    return mount, None


def disk_encryption() -> Check:
    """The volume holding Knight's home should be encrypted: an engagement's evidence, run records and loot are sealed
    to its key once they are written under it (an older engagement's after `knight evidence migrate`), and so are the
    plans written. Among other files, the audit chains, rendered reports, approval ledger, passkey pins
    and counters, halt files and closed markers, call leases, pinned input members, image freshness and waiver files,
    writer cards and configuration are plaintext, and so are plans an older Knight wrote and the key encryption key
    of file custody (DATA-06). The signed scope, the catalog and the planner configuration sit outside the sealed store
    too.

    OK only when the volume is confirmed encrypted; otherwise WARN, never FAIL, since the files are the operator's own.
    """
    home = approval.default_ledger().parent
    mount, encrypted = volume_encryption(home)
    plaintext = (f"among other files, the audit chains, rendered reports, approval ledger, passkey pins and counters, halt "
                 f"files and closed markers, call leases, pinned input members, image freshness and waiver files, writer "
                 f"cards and configuration under {home}, any plan an older Knight wrote, and the key encryption key of "
                 "file custody are plaintext at rest, as are the signed scope, the catalog and the planner configuration "
                 "wherever they are kept; an engagement's evidence, run records and loot (an older engagement's once "
                 "`knight evidence migrate` has sealed them) and the plans this version writes are sealed to the "
                 "engagement's key, which is wrapped on the same disk; keep KNIGHT_HOME on an encrypted disk")
    if encrypted is True:
        return Check("disk encryption", OK, f"{mount}, which holds {home}, is encrypted")
    if encrypted is False:
        # The probe ruled out one scheme, the block or volume level one it can read; a file level scheme (fscrypt on ext4,
        # for one) leaves the block device plain, so the row says what it checked and not that the volume is in plaintext.
        if sys.platform == "darwin":
            return Check("disk encryption", WARN, f"FileVault is off on {mount}: {plaintext}")
        if sys.platform.startswith("linux"):
            return Check("disk encryption", WARN, f"no LUKS volume under {mount}: {plaintext}")
        return Check("disk encryption", WARN, f"{mount} is not confirmed encrypted: {plaintext}")
    return Check("disk encryption", WARN, f"cannot tell whether {mount} is encrypted: {plaintext}")


def signing_key(path: Path) -> Check:
    """The operator's private key file: owner-only, and both halves of a signer pair, read whole by scope.private_pair
    whether or not an anchor is installed; when one is, the pair it pins."""
    if not path.exists():
        return Check("signing key", FAIL, f"{path} does not exist")
    if not _private(path):
        return Check("signing key", FAIL, f"{path} is readable by others; run chmod 600 {path}")
    try:
        found = anchor_file.load()
    except anchor_file.AnchorError as exc:
        return Check("signing key", FAIL, f"{path} is owner-only, and the anchor is refused: {exc}")
    try:
        pair = scope.private_pair(path)
    except (anchor_file.AnchorError, scope.ScopeError) as exc:
        return Check("signing key", FAIL, f"{path}: {exc}")
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm) as exc:
        return Check("signing key", FAIL, f"cannot read {path} as a signer pair private key: {exc}")
    if found is None:
        return Check("signing key", OK, f"{path} is owner-only and is a signer pair, {anchor_file.fingerprint(pair.public())}")
    return Check("signing key", OK, f"{path} is owner-only and is the signer pair the anchor pins, {anchor_file.fingerprint(pair.public())}")


def passkeys() -> Check:
    """Whether any engagement pins passkey approvers, and the mode's rule. A passkey is never a failure in solo or team mode.

    On a host with an anchor and admin mode off, approvals and plan batches need one (OQ7 (a)), so none enrolled warns.
    With none enrolled the row says what holds otherwise: optional until an anchor is installed, or waived by admin mode.
    """
    try:
        current = passkey.settings()
        pins = passkey.read_pins()
    except passkey.PasskeyError as exc:
        return Check("passkeys", FAIL, str(exc))
    if pins:
        return Check("passkeys", OK, f"{len(pins)} engagement(s) pin passkey approvers ({current.mode} mode)")
    if current.required:
        return Check("passkeys", WARN, f"{current.mode} mode requires a passkey on every scope; add one with knight approver add")
    if passkey.approvals_need_passkey(current):
        return Check("passkeys", WARN, "none enrolled; this host has an anchor, so every approval and plan batch needs a passkey the anchor lists: add one with knight approver add")
    if current.anchored:
        # Admin mode (decision B10) is the one reason an anchored host takes approvals with no passkey: name it.
        return Check("passkeys", OK, f"none enrolled ({current.mode} mode); this host's anchor has admin mode on, which waives the passkey every approval and plan batch would otherwise need; knight approver add sets one up, and nothing about you leaves this machine")
    return Check("passkeys", OK, f"none enrolled ({current.mode} mode); optional until a root-owned anchor is installed, and then every approval and plan batch needs one unless the anchor's admin mode is on; knight approver add sets one up, and nothing about you leaves this machine")


def internal_ranges() -> Check:
    """The administrator's list internal mode reaches with no owner's proof (decision 0030), or why it counts for nothing."""
    try:
        listed = ranges.admin_ranges()
    except ranges.RangesError as exc:
        return Check("internal ranges", WARN, f"{exc}; internal mode reaches the private ranges only")
    if not listed:
        return Check("internal ranges", OK, "none listed; internal mode reaches the private ranges alone with no owner's proof")
    return Check("internal ranges", OK, f"{', '.join(listed)} from {passkey.admin_path()}, sha256 {ranges.sha256(listed)}")


def parser_sandbox() -> Check:
    """Whether a tool's output can be read here: the parser sandbox's own self-test, run for real. Where it fails no parser runs
    (sandbox.Session.open), so every call whose tool has one fails, and this row says why."""
    name, kind = "parser sandbox", sandbox.backend()
    if kind == "none":
        return Check(name, WARN, f"none is written for {sys.platform}; a tool's output is read in Knight's own process")
    problems = sandbox.selftest()
    if problems:
        return Check(name, FAIL, f"{kind}: {'; '.join(problems)}; no tool's output is read here until this passes, so every call that has a parser fails")
    return Check(name, OK, f"{kind}: a tool's output is read in a confined child process; its self-test passed just now")


def _re_instance() -> tuple[dict | None, Check | None]:
    """The knight-re instance when it is running, or the check that says why it cannot be used."""
    if sys.platform != "darwin":
        # Not ok: this row looked at nothing, and `--role re` must not pass on a host that has no knight-re.
        return None, Check("knight-re", SKIP, "not macOS; artifact calls need the knight-re VM, which is built for macOS hosts")
    try:
        inst = confine.instance()
    except confine.ConfineError as exc:
        return None, Check("knight-re", WARN, f"{exc}; artifact calls are refused until knight-re runs")
    if inst is None:
        return None, Check("knight-re", WARN, "not created; sandbox/vm/knight-re.sh create, build, then start (artifact calls are refused until then)")
    problems = confine.config_problems(inst)
    if problems:
        return None, Check("knight-re", FAIL, "; ".join(problems))
    if inst.get("status") != "Running":
        return None, Check("knight-re", WARN, f"{inst.get('status', 'unknown').lower()}; sandbox/vm/knight-re.sh start runs it confined")
    return inst, None


RE_VM_OK = ("basis confined_vm: no mounts, no forwards, one listener (SSH on 127.0.0.1), no agent, "
            "no IP route, no DNS, no home files, clean environment, guest alive, FileVault on")


def re_vm() -> Check:
    """The VM artifact calls run in: no mounts or forwards, its host agent under the run sandbox profile (basis confined_vm).

    Checks the live host agent as well as the config: the 2026-10-23 escape hunt found
    a forward open while the config check passed.
    """
    inst, early = _re_instance()
    if early is not None:
        return early
    assert inst is not None
    try:
        problems = confine.host_agent_problems(inst)
        if problems:
            return Check("knight-re", FAIL, "; ".join(problems))
        profile = confine.host_agent_profile(inst)
    except confine.ConfineError as exc:
        return Check("knight-re", FAIL, str(exc))
    if profile != "run":
        why = {"none": "its host agent is not sandboxed, so the guest can reach the host and the internet",
               "build": "it runs under the build profile, which allows the internet; restart it with sandbox/vm/knight-re.sh start"}
        return Check("knight-re", FAIL, why.get(profile, "the host agent's sandbox profile cannot be identified"))
    try:
        problems = (confine.profile_problems(inst) + confine.master_problems(inst)
                    + confine.listener_problems(inst) + confine.log_problems(inst))
    except confine.ConfineError as exc:
        return Check("knight-re", FAIL, str(exc))
    if problems:
        return Check("knight-re", FAIL, "; ".join(problems) + "; restart it with sandbox/vm/knight-re.sh start")
    if not confine.guest_alive(inst):
        return Check("knight-re", FAIL, "limactl says it runs but the guest does not answer; sandbox/vm/knight-re.sh stop, then start")
    try:
        if confine.docker_desktop_vm_running():
            return Check("knight-re", FAIL, "Docker Desktop's VM runs beside knight-re; quit it (both do not fit in memory)")
    except confine.ConfineError as exc:
        return Check("knight-re", FAIL, str(exc))
    if confine.filevault_on() is not True:
        return Check("knight-re", FAIL, "FileVault is not on; artifact calls need it")
    return Check("knight-re", OK, RE_VM_OK)


def re_runtimes() -> Check:
    """The runtimes inside knight-re: runc and runsc, runsc on systrap with no flag that drops limits."""
    _, early = _re_instance()
    if early is not None and early.status == SKIP:
        return Check("re runtimes", SKIP, early.detail)
    if early is not None:
        return Check("re runtimes", early.status if early.status != FAIL else WARN, "skipped: knight-re is not usable")
    try:
        info = confine.docker_info()
    except confine.ConfineError as exc:
        return Check("re runtimes", FAIL, str(exc))
    problems = confine.runtime_problems(info)
    names = sorted(n for n in (info.get("Runtimes") or {}) if n in ("runc", "runsc"))
    if problems:
        return Check("re runtimes", FAIL, "; ".join(problems))
    # The daemon names no gVisor release, so the mark of the script that brought it in is what says which one it is.
    made = confine.build_script_problems()
    if made:
        return Check("re runtimes", WARN, "; ".join(made))
    return Check("re runtimes", OK, f"[{', '.join(names)}], runsc systrap, logs off, docker {info.get('ServerVersion', 'unknown')}, "
                                    "made by this checkout's build script")


NET_VM_OK = ("basis confined_vm_runc: no mounts, no forward but the Docker socket, one listener (SSH on 127.0.0.1), "
             "no agent, no IP route, no DNS, no home files, clean environment, guest alive, Docker Desktop's VM and "
             "knight-re off, FileVault on")


def _net_instance() -> Check | None:
    """None when knight-net is created, its config passes and it runs; otherwise the check that says why its rows
    cannot pass. Not created, stopped or unreadable is a warning, as for knight-re: a session that never uses knight-net
    is not failed by it, and every call of a scope naming knight-net is refused until it runs."""
    if sys.platform != "darwin":
        # Not ok: this row looked at nothing, and `--role net` must not pass on a host that has no knight-net.
        return Check("knight-net", SKIP, "not macOS; web calls of a scope naming knight-net need the knight-net VM, "
                                         "which is built for macOS hosts")
    try:
        inst = confine.instance(confine.NET)
    except confine.ConfineError as exc:
        return Check("knight-net", WARN, f"{exc}; calls of a scope naming knight-net are refused until knight-net runs")
    if inst is None:
        return Check("knight-net", WARN, "not created; sandbox/vm/knight-net.sh create, build, then start (calls of a scope "
                                         "naming knight-net are refused until then)")
    problems = confine.config_problems(inst, confine.NET)
    if problems:
        return Check("knight-net", FAIL, "; ".join(problems))
    if inst.get("status") != "Running":
        return Check("knight-net", WARN, f"{str(inst.get('status', 'unknown')).lower()}; {confine.NET_START} runs it confined")
    return None


def net_vm() -> Check:
    """The VM a web call of a knight-net scope runs in, confined as knight-re is (basis confined_vm_runc).

    It reads the confinement half of `confine.net_problems`, the very list a knight-net call checks before it runs
    (decision 0020, as amended), so doctor and the call never disagree: the config, the live host agent and its
    profile, the ssh master, the listeners, the logs, the guest, Docker Desktop's VM and knight-re's host agent off,
    and FileVault.
    """
    early = _net_instance()
    if early is not None:
        return early
    problems = confine._net_vm_problems()
    if problems:
        return Check("knight-net", FAIL, "; ".join(problems))
    return Check("knight-net", OK, NET_VM_OK)


NET_RELAY_OK = "port 60023 free on every Mac address, no turn in knight-net's guest"


def net_relay() -> Check:
    """The net relay's port and the turn. The run profile allows port 60023 on every
    address the Mac owns, so the row fails on any socket there that is not Knight's net relay listening on 127.0.0.1
    under its own profile (confine.relay_port_problems). A relay that holds it means a call runs, and its turn is that
    call's; otherwise a turn left in the guest fails the row (the no-turn probe), asked only while knight-net runs."""
    if sys.platform != "darwin":
        return Check("net relay", SKIP, "not macOS; the net relay runs beside knight-net on macOS alone")
    try:
        problems, relays = confine.relay_port_problems()
    except confine.ConfineError as exc:
        return Check("net relay", FAIL, str(exc))
    if problems:
        return Check("net relay", FAIL, "; ".join(problems))
    orphans = [pid for pid in relays if parent_gone(pid)]
    if orphans:
        return Check("net relay", WARN, f"an orphan net relay holds 127.0.0.1:60023 (pid {', '.join(str(p) for p in orphans)}): its run loop is gone, "
                                        "so no call is carrying it; knight halt ends it, or kill it by its pid")
    if relays:
        return Check("net relay", OK, f"a call's net relay is open on 127.0.0.1:60023 (pid {', '.join(str(p) for p in relays)}); the turn in the guest is that call's")
    # Decided on knight-net's status alone: stopped or not created, no turn can stand; running,
    # the no-turn probe asks; anything else, the row cannot tell.
    try:
        inst = confine.instance(confine.NET)
    except confine.ConfineError as exc:
        return Check("net relay", WARN, f"port 60023 free on every Mac address; knight-net's status cannot be read ({exc}), so a turn left in its guest was not looked for")
    status = None if inst is None else inst.get("status")
    if inst is None or status == "Stopped":
        return Check("net relay", OK, f"port 60023 free on every Mac address; knight-net is not running ({'not created' if inst is None else 'stopped'}), so no turn can stand")
    if status != "Running":
        return Check("net relay", WARN, f"port 60023 free on every Mac address; knight-net is {str(status).lower()}, so a turn left in its guest was not looked for")
    turn = confine.turn_problems()
    if turn:
        return Check("net relay", FAIL, "; ".join(turn))
    return Check("net relay", OK, NET_RELAY_OK)


def parent_gone(pid: int) -> bool:
    """Whether the relay `pid` lost its run loop: its parent is pid 1, or cannot be read."""
    return confine.parent_pid(pid) in (1, None)


def net_runtimes() -> Check:
    """knight-net's daemon, the runtime half of `confine.net_problems`: rootless, cgroup version 2, logs off, no runsc
    registered, and not Docker Desktop's. It is the daemon's own word, which VM root controls."""
    early = _net_instance()
    if early is not None and early.status == SKIP:
        return Check("net runtimes", SKIP, early.detail)
    if early is not None:
        return Check("net runtimes", early.status if early.status != FAIL else WARN, "skipped: knight-net is not usable")
    try:
        info = confine.docker_info(confine.NET)
    except confine.ConfineError as exc:
        return Check("net runtimes", FAIL, str(exc))
    problems = confine.net_runtime_problems(info)
    if problems:
        return Check("net runtimes", FAIL, "; ".join(problems))
    names = sorted(info.get("Runtimes") or {})
    return Check("net runtimes", OK, f"[{', '.join(names)}], rootless, cgroup 2, logs off, no runsc, "
                                     f"docker {info.get('ServerVersion', 'unknown')}")


def net_images_loaded() -> Check:
    """Each image knight-net's manifest records is on knight-net's daemon, under the name a call runs it by, with the
    id knight net images export recorded: what sandbox/vm/knight-net.sh build loaded is what the export saved.

    Each manifest line is mapped back to its image by its tar's name (images.net_refs). A line naming no image a call
    runs now, an image a call runs that the manifest does not hold, an image knight-net does not have and one whose id
    there is another each fail. It asks knight-net's daemon for ids alone, which is the guest's own word.

    The manifest is read beside LIMA_HOME (images.net_images_folder). An export folder still under LIMA_HOME, where
    Lima reads it as a broken instance, is named at the row's end and makes an ok a warning; it is never read.
    """
    check = _images_check("knight-net", _net_instance())
    old = confine.lima_home() / "knight-net-images"
    if check.status == SKIP or not (old.exists() or old.is_symlink()):
        return check
    note = f"an old export folder {old} is under LIMA_HOME, where Lima reads it as a broken instance; delete it"
    return Check(check.name, WARN if check.status == OK else check.status, f"{check.detail}; {note}")


def re_images_loaded() -> Check:
    """The net images row for knight-re (milestone M7): each image knight-re's manifest records is on knight-re's daemon,
    under the name a call runs it by, with the id knight re images export recorded, so a build that left another set is
    found before the first call rather than by that call's refusal (images._re_loaded asks the same of one image).

    The manifest beside LIMA_HOME (images.re_images_folder), each line mapped back to its image by its tar's name
    (images.re_refs), and knight-re's daemon asked for ids alone, at the socket Lima forwards into its instance folder,
    as the re runtimes row asks it. A tool of others is held to its install record with that id as well
    (supply.installed_refusal), as a call holds its own image, whose label the id fixes. A failure ends with the words a
    call's own refusal ends with (images.RE_RELOAD), or the install record's own words.
    knight-re's export folder never stood under LIMA_HOME, so no old one is looked for there.
    """
    _, early = _re_instance()
    return _images_check("knight-re", early)


def _images_check(vm: str, early: Check | None) -> Check:
    """The images row of `vm`, knight-net or knight-re, without the net row's word on an old export folder; `early`
    is the check that says why the VM cannot be used, or None."""
    name = f"{vm.removeprefix('knight-')} images"
    if early is not None and early.status == SKIP:
        return Check(name, SKIP, early.detail)
    if early is not None:
        return Check(name, early.status if early.status != FAIL else WARN, f"skipped: {vm} is not usable")
    net = vm == "knight-net"
    daemon = daemons.knight_net() if net else daemons.knight_re()
    if daemon is None:
        return Check(name, FAIL, f"{vm}'s Docker socket {daemons.knight_net_socket() if net else daemons.knight_re_socket()} is not there")
    bound: dict[str, str] = {}
    optional: set[str] = set()
    try:
        rows = images.read_net_manifest() if net else images.read_re_manifest()
        if net:
            # The lab page's image is mapped whether or not the lab tests' switch is set, and never required: an export made
            # under the switch carries it and one made without does not, and the row reads the same either way.
            refs = images.net_refs(lab=True)
            optional = {file for file, ref in refs.items() if ref == images.lab_ref(images.NET_LAB_PAGE)}
        else:
            held = images.re_ref_rows()
            refs = {file: ref for file, (ref, _) in held.items()}
            # A call on knight-re holds a tool of others to its install record too (images._re_loaded), so the row
            # does, with the id knight-re gives.
            bound = {file: build for file, (_, build) in held.items()}
    except images.ImageError as exc:
        return Check(name, FAIL, str(exc))
    export, build = images.VM_WORDS[vm]
    reload = f"; run {export}, then {build}" if net else images.RE_RELOAD
    problems = []
    for _, file, recorded in rows:
        ref = refs.pop(file, None)
        if ref is None:
            problems.append(f"the manifest's {file} names no image a {vm} call runs now{reload}")
            continue
        try:
            found = images.image_id(ref, daemon=daemon)
        except (daemons.DaemonError, images.ImageError) as exc:
            # An answer that is no image id fails this row, never the whole of doctor.
            return Check(name, FAIL, str(exc))
        if found is None:
            problems.append(f"{ref} is not on {vm}{reload}")
        elif found != recorded:
            problems.append(f"{ref} is {found[:19]} on {vm}, and {export} recorded {recorded[:19]}{reload}")
        elif file in bound:
            why = supply.installed_refusal(bound[file], found)
            if why is not None:
                problems.append(why)
    problems += [f"{ref} is not in {vm}'s manifest{reload}" for file, ref in refs.items() if file not in optional]
    if problems:
        return Check(name, FAIL, "; ".join(problems))
    return Check(name, OK, f"{len(rows)} images, each under the name a call runs it by with the id {export} recorded")


def vm_neighbours() -> Check:
    """Any two of Docker Desktop's VM, knight-re and knight-net running: no two fit in memory together (docs/runtime.md).

    `re_vm` and `net_vm` fail on their own pairs, but a session skips the rows outside its role, so the machine group
    keeps a row of its own that every role runs. An instance that cannot be read never hides a pair the other two make.
    It only lists the instances; it starts nothing.
    """
    if sys.platform != "darwin":
        return Check("vm neighbours", SKIP, "not macOS; Docker Desktop's VM, knight-re and knight-net are macOS neighbours")
    if shutil.which("limactl") is None:
        return Check("vm neighbours", OK, "limactl is not installed, so neither knight-re nor knight-net runs on this machine")
    running, unread = [], []
    for name in (confine.NAME, confine.NET):
        try:
            inst = confine.instance(name)
        except confine.ConfineError as exc:
            unread.append(f"{name}: {exc}")
            continue
        if inst is not None and inst.get("status") == "Running":
            running.append(name)
    if running or unread:
        try:
            if confine.docker_desktop_vm_running():
                running.insert(0, "Docker Desktop's VM")
        except confine.ConfineError as exc:
            unread.insert(0, str(exc))
    if len(running) == 3:
        return Check("vm neighbours", FAIL, f"{running[0]}, {running[1]} and {running[2]} all run; quit two of them "
                                            "(no two fit in memory)")
    if len(running) == 2:
        return Check("vm neighbours", FAIL, f"{running[0]} runs beside {running[1]}; quit one of them (both do not fit in memory)")
    if unread:
        return Check("vm neighbours", WARN, f"{'; '.join(unread)}; cannot tell whether two of Docker Desktop's VM, "
                                            "knight-re and knight-net run together")
    if running:
        return Check("vm neighbours", OK, f"{running[0]} runs alone; Docker Desktop's VM is off")
    return Check("vm neighbours", OK, "neither knight-re nor knight-net is running")


def tools_installed(root: Path | None = None, daemon: daemons.Daemon | None = None) -> Check:
    """Whether gpgv is found where the install looks (supply.gpgv_path), each third-party tool the consent screen lists is installed, and the daemon still gives
    each installed image the id the manifest recorded (supply.install). It asks the lanes daemon, or `daemon`, for ids
    alone and builds nothing.

    A tool counts as installed only when the manifest holds a row at the build context its folder hashes to now, with
    the machine lock in force (supply.effective_lock), as a call holds it (supply.installed_refusal): a row for an
    older folder or lock is not this install.

    A missing gpgv, a manifest Knight cannot read, an image present under an installed tag with another id and an
    install record holding a row the tools chain does not (supply.unheld) fail: an install cannot check nmap's
    signature, an image under an installed tag is not the one built, and that tool's calls refuse as
    tool_state_untrusted. A tool not installed is a warning, as are an installed tag the daemon holds no image under
    (after a prune or a Docker reset; its calls refuse tool_not_installed, uncounted), a daemon that does not answer, an install record left behind (supply.install_record_path), which names a pending
    install, and a machine lock row the checkout's lock moved past (supply.moved_locks); a tool whose trust row pins
    no identity and that is not exempt by name (supply.exempt), that waits for the maintainer (supply.unasked), or
    whose status in the catalog keeps it out (supply.refusal), is named as not installable yet, with which it is.
    """
    failing, warning, notes = [], [], []
    record = supply.install_record_path()
    if os.path.lexists(record):
        warning.append(f"an install was cut off, and its record {record} holds rows not yet written to the manifest "
                       "and the machine lock; run knight tools install to settle it")
        try:
            loose = supply.unheld()
        except (supply.LockError, audit.AuditError, OSError, UnicodeDecodeError, ValueError) as exc:
            failing.append(f"the install record {record} cannot be checked against the tools chain: {exc}")
        else:
            if loose:
                failing.append(f"the install record {record} holds rows the tools chain has no tool_installed entry "
                               f"for, so these tools' calls refuse as tool_state_untrusted: {', '.join(loose)}; run "
                               "knight tools install to settle them")
    if supply.gpgv_path() is None:
        failing.append(f"gpgv is not at any of {', '.join(supply.GPGV_PATHS)}, where knight tools install looks for it, "
                       "so it cannot check a release's signature; install GnuPG's gpgv")
    try:
        shown = supply.screen(root)
        listed = [tool["tool"] for tool in shown.tools]
        rows = {row.tool: row for row in supply.trust_rows(root)}
        held = supply.manifest()
        catalog = supply._catalog_tools(supply._repo(root))
        # A tool no call can use yet, or on this machine, is asked for by name (supply.left_out): it is wanted here once somebody installed it.
        apart = [tool for tool in listed if tool in rows and supply.left_out(rows[tool], catalog)]
        later = [tool for tool in listed if tool not in rows or (tool in shown.refused and not (tool in apart and tool in held))]
        wanted = [tool for tool in listed if tool not in later]
        # Each wanted tool's row at the context its folder hashes to now, as a call names its image (binding).
        installed: dict[str, supply.ManifestRow] = {}
        for folder, tool in supply.locked_folders(root).items():
            if tool not in wanted:
                continue
            context = images.source_sha256(folder, root, lock=supply.effective_lock(folder, root))
            tag = f"knight-{folder}:{context[:16]}"
            row = next((r for r in held.values() if r.context_sha256 == context and r.tag == tag), None)
            if row is not None:
                installed[tool] = row
        # A warning, never a refusal: the machine lock's row stays in force until the next install.
        warning.extend(supply.moved_notice(tool) for tool in supply.moved_locks(root).values())
    except (supply.ConsentError, supply.TrustRootError, supply.LockError, images.ImageError, OSError) as exc:
        return Check("tools", FAIL, "; ".join([*failing, f"cannot read the installed tools: {exc}"]))
    missing = [tool for tool in wanted if tool not in installed]
    moved, gone, elsewhere, here = [], [], [], []
    try:
        daemon = daemon or daemons.lanes()
        for tool in wanted:
            row = installed.get(tool)
            if row is None:
                continue
            if row.docker != {"name": daemon.name, "host": daemon.host}:
                elsewhere.append(f"{tool} (on {row.docker['name']})")
                continue
            found = images.image_id(row.tag, daemon=daemon)
            if found is None:
                gone.append(f"the daemon holds no image under {tool}'s tag {row.tag}, as after a prune or a Docker "
                            "reset, so its calls refuse tool_not_installed")
            elif found != row.image_id:
                moved.append(f"{tool}'s image {row.tag} has id {found[:19]}, and the manifest records "
                             f"{row.image_id[:19]}")
            else:
                here.append(tool)
    except (daemons.DaemonError, images.ImageError) as exc:
        warning.append(f"cannot ask the daemon for the installed image ids: {exc}")
    if moved:
        failing.append("; ".join(moved) + "; run knight tools install to build it again")
    if gone:
        warning.append("; ".join(gone) + "; run knight tools install to build it again")
    if missing:
        warning.append(f"not installed: {', '.join(missing)}; run knight tools install")
    if elsewhere:
        warning.append(f"installed on another daemon than the lanes daemon: {', '.join(elsewhere)}; run knight tools "
                       "install to build it here")
    if here:
        notes.append(f"{', '.join(here)} installed")
    waits = [tool for tool in later if tool in rows and supply.unasked(rows[tool])]
    unpinned = [tool for tool in later if tool not in waits and (tool not in rows or supply.unfetchable(rows[tool]) is not None)]
    if unpinned:
        notes.append(f"not installable yet: {', '.join(unpinned)}, whose trust row pins no identity Knight verifies")
    if waits:
        notes.append(f"not installable yet: {', '.join(waits)}, until the maintainer agrees to how each is taken")
    if named := [tool for tool in later if tool in apart]:
        notes.append(f"left out of the install: {', '.join(named)}, which no call can use {'on this machine' if all(supply.not_for_here(catalog.get(tool)) for tool in named) else 'yet'}; "
                     "knight tools install --also NAME takes one")
    if asked := [tool for tool in later if tool not in waits and tool not in unpinned and tool not in apart]:
        notes.append(f"not installable yet: {', '.join(asked)}, whose install Knight's maintainer has not agreed to yet")
    detail = "; ".join([*failing, *warning, *notes])
    return Check("tools", FAIL if failing else WARN if warning else OK, detail or "no third-party tool to install")


def run_all(key: Path | None = None, role: str = "all") -> list[Check]:
    """Every row in ROWS, in order; a row outside `role` reads SKIP, and signing_key runs last when `key` names a file."""
    if role not in ROLES:
        raise ValueError(f"role must be one of {ROLES}, not {role!r}")
    module = sys.modules[__name__]
    checks: list[Check] = []
    for group, name, function in ROWS:
        if role != "all" and group not in (MACHINE, role):
            checks.append(Check(name, SKIP, f"not checked: this session runs the {role} role"))
            continue
        row: Callable[[], Check] = getattr(module, function)
        try:
            checks.append(row())
        except anchor_file.AnchorError as exc:
            # A row that reads the Knight home fails when the anchor refuses it (a home it does not pin, or an anchor
            # that cannot be trusted), and the rows after it still run, so doctor shows what is wrong.
            checks.append(Check(name, FAIL, str(exc)))
    if key is not None:
        checks.append(signing_key(key))
    return checks


# --- The evidence key's custody, the store's backups, and the engagements not yet sealed -----------------


def _chains() -> list[tuple[str, list[dict[str, Any]] | None, str]]:
    """Every audit chain under the Knight home, by engagement: its verified entries, or None and why it cannot be read.

    Each chain is read under its shared lock, as every reader does, and nothing is written.
    """
    folder = approval.default_ledger().parent / "audit"
    names = sorted(p.name.removesuffix(".jsonl") for p in folder.glob("*.jsonl")) if folder.is_dir() else []
    chains: list[tuple[str, list[dict[str, Any]] | None, str]] = []
    for name in names:
        try:
            chains.append((name, audit.entries(name), ""))
        except audit.AuditError as exc:
            chains.append((name, None, str(exc)))
    return chains


def _key_custody(entries: list[dict[str, Any]]) -> str | None:
    """The custody kind the chain's `evidence_key` entry names, or None when the engagement has no key."""
    for entry in entries:
        data = entry.get("data")
        if entry.get("kind") == keystore.KEY and isinstance(data, dict):
            return str(data.get("custody"))
    return None


def _made_under(kind: str) -> list[str]:
    """The engagements whose chain says their evidence key was made under custody `kind`, sorted."""
    return sorted(name for name, entries, _ in _chains() if entries is not None and _key_custody(entries) == kind)


def custody() -> Check:
    """The custody kind evidence keys are kept under (KEY-01), as `[evidence] custody` in knight.toml names it.

    Passphrase custody reads ok. File custody warns: its key encryption key sits on the same disk as the store, so it
    suits tests, CI and scopes the operator owns, and keystore.create refuses it for a letter mode scope. No scope is
    kept under the Knight home, so the row cannot name one. A key never changes custody, so the row names each
    engagement whose chain says its key was made under the other kind: under passphrase custody the keys file custody
    wraps on this disk, and under file custody the keys a passphrase still wraps. A kind this version does not have
    fails: no key could be made.
    """
    try:
        kind = keystore.configured().kind
    except keystore.KeystoreError as exc:
        return Check("custody", FAIL, f"{exc}; no engagement can get an evidence key until it is fixed")
    kek = keystore.FileCustody.path()
    if kind == keystore.FileCustody.kind:
        detail = (f"file: evidence keys are wrapped under the key encryption key in {kek}, on the same disk as the "
                  "evidence; it suits tests, CI and scopes you own, and is refused for a letter mode scope; set "
                  "[evidence] custody = \"passphrase\" in knight.toml for client work")
        on_passphrase = _made_under(keystore.PassphraseCustody.kind)
        if on_passphrase:
            keys = f"the key of {on_passphrase[0]} was" if len(on_passphrase) == 1 else f"the keys of {', '.join(on_passphrase)} were"
            detail += f"; {keys} made under passphrase custody, and every command that reads them still asks for it"
        return Check("custody", WARN, detail)
    passes, memory, lanes = keystore.ARGON2ID
    detail = (f"{kind}: each engagement's evidence key is wrapped under your passphrase with Argon2id ({passes} passes, "
              f"{memory // 1024} MiB, {lanes} lanes); read commands and a run that replays a finding, maps an origin's scripts or reads a binary ask for it "
              "(knight run with a replay call, an API map call or a call on a binary, and knight verify, once before the first call); other runs never do")
    on_file = _made_under(keystore.FileCustody.kind)
    if on_file:
        return Check("custody", WARN, f"{detail}; but the keys of {', '.join(on_file)} were made under file custody, and "
                                      f"{kek} unwraps them from this disk")
    return Check("custody", OK, detail)


SNAPSHOT_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{6}")


def _migrations() -> list[tuple[str, datetime]]:
    """Each engagement whose chain records a migration, with the time of its `evidence_migrated` entry."""
    found: list[tuple[str, datetime]] = []
    for name, entries, _ in _chains():
        for entry in entries or []:
            if entry.get("kind") != records.MIGRATED:
                continue
            try:
                found.append((name, datetime.strptime(str(entry.get("time")), "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)))
            except ValueError:
                pass
            break
    return found


def _snapshots(tmutil: str) -> list[tuple[str, datetime]] | None:
    """The local snapshots of /, by the date tmutil prints in local time; None when tmutil cannot list them."""
    proc = _run([tmutil, "listlocalsnapshotdates", "/"])
    if proc is None or proc.returncode != 0:
        return None
    dates = [line.strip() for line in proc.stdout.splitlines() if SNAPSHOT_DATE.fullmatch(line.strip())]
    return [(date, datetime.strptime(date, "%Y-%m-%d-%H%M%S").astimezone()) for date in dates]


def backups() -> Check:
    """Whether Time Machine copies the sealed store or the key encryption key, and whether a local snapshot of the disk
    predates a migration.

    Close cannot reach a copy a backup made, so the store and the key encryption key of file custody are kept out of
    Time Machine (keystore.create excludes them when it makes a key, and `knight evidence migrate` again). A local snapshot taken before an engagement was migrated
    holds the plaintext the migration replaced. Read with `tmutil isexcluded` and `tmutil listlocalsnapshotdates /`;
    doctor excludes nothing itself. Off macOS there is no Time Machine, and other backups cannot be told.
    """
    store, kek = records.engagements_dir(), keystore.FileCustody.path()
    held = [path for path in (store, kek) if path.exists()]
    moved = _migrations()
    if not held and not moved:
        return Check("backups", OK, f"no sealed store under {store.parent} yet")
    tmutil = keystore.TMUTIL
    if tmutil is None:
        return Check("backups", WARN, f"cannot tell whether a backup copies {store}: Knight checks Time Machine on macOS "
                                      "only; keep it and any key encryption key out of every backup, since close cannot "
                                      "reach a copy")
    problems: list[str] = []
    for path in held:
        proc = _run([tmutil, "isexcluded", str(path)])
        said = proc.stdout if proc is not None and proc.returncode == 0 else ""
        if "[Excluded]" in said:
            continue
        if "[Included]" in said:
            problems.append(f"Time Machine copies {path}, and close cannot reach a copy; run: tmutil addexclusion {path}")
        else:
            problems.append(f"cannot tell whether Time Machine copies {path}")
    if moved:
        snapshots = _snapshots(tmutil)
        if snapshots is None:
            problems.append("cannot list the local snapshots of /, which may hold plaintext from before a migration")
        else:
            for name, when in moved:
                older = [date for date, taken in snapshots if taken < when]
                if older:
                    problems.append(f"the local snapshots of / from {', '.join(older)} predate the migration of {name} "
                                    "and hold the plaintext it replaced until macOS removes them")
    if problems:
        return Check("backups", WARN, "; ".join(problems))
    snapshot_note = "; no local snapshot predates a migration" if moved else ""
    return Check("backups", OK, f"Time Machine skips {', '.join(str(path) for path in held)}{snapshot_note}")


def closed_chains() -> Check:
    """Whether a closed engagement's chain holds entries after its close (audit.after_close_lines), named and never refused.

    WARN names each engagement with a kind after its close that Knight's own code is not expected to write there, or a
    pause or legal hold opened after the close that no acknowledgement or release follows. OK gives the count when every
    entry after a close is of an expected kind (audit.AFTER_CLOSE_EXPECTED). A chain that does not verify is the evidence
    row's to name (X-seal-after-close)."""
    flagged: list[str] = []
    seen = 0
    for name, entries, _why in _chains():
        if entries is None:
            continue
        seen += len(audit.after_close(entries))
        # The detection's fields decide, never the ending of a printed sentence.
        open_ = [audit.after_close_line(found).removeprefix("after close: ") for found in audit.after_close_findings(entries)
                 if found.flagged]
        if open_:
            flagged.append(f"{name}: {'; '.join(open_)}")
    if flagged:
        return Check("closed chains", WARN, "entries after a close: " + " | ".join(flagged) + "; knight audit verify names each one")
    if seen:
        return Check("closed chains", OK, f"{seen} entr{'y' if seen == 1 else 'ies'} after a close, each of a kind Knight writes there")
    return Check("closed chains", OK, "no chain holds an entry after its close")


def evidence_sealed() -> Check:
    """Whether every engagement's records are sealed. An engagement whose chain names records written before sealing is
    refused by runs and read commands until `knight evidence migrate` seals them; a chain that does not verify is named,
    since nothing can be told about it."""
    chains = _chains()
    pending = [name for name, entries, _ in chains if entries is not None and records.unmigrated(entries, name)]
    broken = [f"{name} ({why})" for name, entries, why in chains if entries is None]
    problems: list[str] = []
    if pending:
        problems.append("records written before evidence was sealed stay plaintext, and runs and reads refuse them, until "
                        "you run: " + "; ".join(records.migrate_command(name) for name in pending))
    if broken:
        problems.append(f"the audit chain of {', '.join(broken)} does not verify; run knight audit verify on it")
    if problems:
        return Check("evidence", WARN, "; ".join(problems))
    if not chains:
        return Check("evidence", OK, f"no engagement under {approval.default_ledger().parent} yet")
    count = f"{len(chains)} engagement{'' if len(chains) == 1 else 's'}"
    return Check("evidence", OK, f"every engagement's records are sealed ({count})")


# --- The event log's folder, knightd's heartbeat and the dead man's switch's receiver --------------------

# How many heartbeat periods (knightd.HEARTBEAT_SECONDS) may pass before the heartbeat row warns that a running
# knightd's loop has made no healthy pass.
STALE_HEARTBEATS = 3
# How many parts the event log row names in each of its warnings.
NAMED_PARTS = 3


def _named(parts: list[str]) -> str:
    more = len(parts) - NAMED_PARTS
    return ", ".join(parts[:NAMED_PARTS]) + (f" and {more} more" if more > 0 else "")


def _log_parts(folder: Path) -> list[tuple[Path, os.stat_result, bool]]:
    """The event log's folder and what is in it where eventlog.py writes, each with its lstat, so no link is
    followed, and whether eventlog keeps a folder there: the log's folder, its engagements folder and each
    engagement's folder are folders, and every other part is a file."""
    found = [(folder, os.lstat(folder), True)]
    levels = [folder] if stat.S_ISDIR(found[0][1].st_mode) else []
    while levels:
        level = levels.pop()
        with os.scandir(level) as entries:
            for entry in entries:
                where = Path(entry.path)
                depth = len(where.relative_to(folder).parts)
                # Below the log's folder only `engagements` and, inside it, each engagement are folders.
                kept = (depth == 1 and entry.name == eventlog.ENGAGEMENTS) or depth == 2
                found.append((where, entry.stat(follow_symlinks=False), kept))
                if kept and entry.is_dir(follow_symlinks=False):
                    levels.append(where)
    return sorted(found, key=lambda part: part[0])


def event_log() -> Check:
    """The event log's folder, `$KNIGHT_HOME/events` (eventlog.py): absent, which is ok, since the first event makes
    it owner-only; or owner-only, each part the folder or regular file of this user eventlog keeps there, and no
    file past eventlog.MAX_FILE_BYTES, which emit rotates at. Each other state warns and never fails: an event that
    cannot be written is dropped with one warning, and nothing decides from the log. It is read with lstat and
    scandir only, so a link is never followed, and doctor makes no folder."""
    folder = paths.home() / eventlog.FOLDER
    try:
        parts = _log_parts(folder)
    except FileNotFoundError:
        if not os.path.lexists(folder):
            return Check("event log", OK, f"no event log yet; the first event makes {folder} owner-only")
        return Check("event log", WARN, f"a part of {folder} went away while doctor read it; run doctor again")
    except OSError as exc:
        return Check("event log", WARN, f"cannot read {folder} ({exc.strerror or type(exc).__name__}); an event that "
                                        "cannot be written there is dropped")
    me = os.geteuid()
    wrong = [str(p) for p, st, kept in parts
             if st.st_uid != me or not (stat.S_ISDIR(st.st_mode) if kept else stat.S_ISREG(st.st_mode))]
    loose = [str(p) for p, st, _ in parts if str(p) not in wrong and stat.S_IMODE(st.st_mode) & 0o077]
    over = [str(p) for p, st, _ in parts if stat.S_ISREG(st.st_mode) and st.st_size > eventlog.MAX_FILE_BYTES]
    problems = []
    if wrong:
        problems.append(f"not the folder or regular file of this user the event log keeps there: {_named(wrong)}; "
                        "the log refuses it and drops the events it would hold")
    if loose:
        problems.append(f"readable by others: {_named(loose)}; run chmod go-rwx on each")
    if over:
        problems.append(f"past the cap of {eventlog.MAX_FILE_BYTES} bytes a log file rotates at: {_named(over)}")
    if problems:
        return Check("event log", WARN, "; ".join(problems))
    files = sum(stat.S_ISREG(st.st_mode) for _, st, _ in parts)
    return Check("event log", OK, f"{folder} is owner-only: {files} file{'' if files == 1 else 's'}, none past the cap "
                                  f"of {eventlog.MAX_FILE_BYTES} bytes")


def heartbeat() -> Check:
    """knightd's heartbeat (observe.read_heartbeat), by the check knight status makes: with knightd down there is
    nothing to read, which is ok. For a running knightd the heartbeat counts only when its pid is the lock holder's
    and its start time is that process's (knightd.process_started); its age is ok up to STALE_HEARTBEATS heartbeat
    periods and warns past them, since the loop writes it only on a pass whose queue read answered and whose pump
    thread was alive. None yet, one that is not the running knightd's, and a lock file that cannot be read warn too."""
    try:
        holder = intake.Client(paths.home() / "run").holder()
    except intake.ClientError as exc:
        return Check("heartbeat", WARN, f"not known whether knightd runs: {exc}")
    if holder is None:
        return Check("heartbeat", OK, "knightd is down")
    record = observe.read_heartbeat()
    if record is None:
        return Check("heartbeat", WARN, f"knightd (pid {holder}) runs and has written no heartbeat that reads; its loop "
                                        f"writes one every {knightd.HEARTBEAT_SECONDS:g}s while its queue and pump answer")
    started = knightd.process_started(holder)
    if started is None or record["pid"] != holder or record["started"] != started:
        return Check("heartbeat", WARN, f"the heartbeat is not the running knightd's (pid {holder}): a stale record")
    age = max(0, int(observe.clock() - record["time"]))
    if age > STALE_HEARTBEATS * knightd.HEARTBEAT_SECONDS:
        return Check("heartbeat", WARN, f"knightd (pid {holder}) last made a healthy pass {age}s ago; its loop, queue "
                                        f"read or pump thread may be stuck, and kill -USR1 {holder} writes every "
                                        "thread's stack to run/knightd.log, though on Python 3.14 it can end knightd "
                                        "(docs/events.md, The stack dump)")
    return Check("heartbeat", OK, f"knightd (pid {holder}) made a healthy pass {age}s ago")


def deadman_receiver() -> Check:
    """The dead man's switch as alerts.toml gives it now (deadman.load): on, or the reason it is off, which warns,
    no receiver set among them. Never the address: load's reasons name none, and the receiver is not shown. Doctor
    sends nothing to it. A running knightd read the file when it started; knight status shows that knightd's own
    state."""
    receiver, state = deadman.load()
    if receiver is not None:
        return Check("dead man's switch", OK, f"{state}: knightd pings the receiver {deadman.FILE} names while it runs; "
                                              f"it reads {deadman.FILE} only when it starts")
    return Check("dead man's switch", WARN, f"{state}; no one is told when knightd stops without saying so")


def broker_keys() -> Check:
    """Each engagement's brokered sources and their API keys, read from its verified audit chain alone (_broker_problems).

    It names a source whose lookups run through a broker that the chain has asked and keeps no key for, a source whose
    brokers refused requests or lost a report, and a key old enough to replace: from osint.key_warn_days of its max age,
    which the key's last brokered start or key_too_old refusal names (osint.KEY_MAX_AGE_DAYS when none does), counted
    from the chain's tool_key entry that added it, as a lookup's refusal counts it. A source the chain never asked is not
    named, since doctor reads no scope. A key's age is named only for a keyed osint source (_is_keyed), the one kind
    knight osint key add takes: a token slot is none, whatever toolkey's table holds, and its age cap is toolkey's,
    which knight mcp key list shows. A chain that does not verify is left to the evidence row. A closed engagement
    (audit.closed_entry) is skipped: close removed its keys and it takes no new one, so nothing named there could be
    acted on."""
    at = datetime.now(UTC)
    problems: list[str] = []
    keyed: dict[str, bool] = {}
    for name, entries, _ in _chains():
        if entries is not None and audit.closed_entry(entries) is None:
            problems.extend(_broker_problems(name, entries, at, keyed))
    if problems:
        return Check("broker keys", WARN, "; ".join(problems))
    return Check("broker keys", OK, "no engagement's chain names a keyed source without a key, a broker refusal or lost report, or a key due for replacing")


def _is_keyed(tool: object, keyed: dict[str, bool]) -> bool:
    """Whether `tool` is an osint source whose profile names a broker map, so its lookups take a key; asked once each."""
    if not isinstance(tool, str):
        return False
    if tool not in keyed:
        try:
            keyed[tool] = osint.broker_map(tool) is not None
        except osint.OsintError:
            keyed[tool] = False
    return keyed[tool]


def _broker_problems(name: str, entries: list[dict[str, Any]], at: datetime, keyed: dict[str, bool]) -> list[str]:
    """What broker_keys names in the engagement `name` from its verified chain `entries`, at the time `at`."""
    asked: set[str] = set()
    refused: dict[str, dict[str, dict[str, int]]] = {}
    lost: dict[str, set[str]] = {}
    max_days: dict[str, int] = {}
    for e in entries:
        data = e.get("data")
        if not isinstance(data, dict):
            continue
        if e.get("kind") == audit.CALL_STARTED and data.get("lane") == osint.LANE and _is_keyed(data.get("tool"), keyed):
            asked.add(data["tool"])
            _note_max_age(data, max_days)
        if e.get("kind") != osint.QUERY or not _is_keyed(data.get("source"), keyed):
            continue
        source, call_id = data["source"], data.get("call_id")
        # A key_too_old refusal is written before any start, so it names the max age it was held to itself.
        _note_max_age(data, max_days)
        asked.add(source)
        if not isinstance(call_id, str):
            continue
        # All of a call's queries carry the same counts, so each call is counted once.
        if data.get("broker_report") == osint.BROKER_REPORT_LOST:
            lost.setdefault(source, set()).add(call_id)
        elif isinstance(data.get("broker_refused"), dict):
            counts = {code: n for code, n in data["broker_refused"].items() if type(n) is int and n > 0}
            if counts:
                refused.setdefault(source, {})[call_id] = counts
    live = osint.live_keys(entries)
    add = "knight osint key add"
    problems = [f"engagement {name} has asked source {source}, whose lookups run through a broker, and keeps no API key for it, "
                f"so each lookup is refused {osint.TOOL_KEY_MISSING}; add one with {add}"
                for source in sorted(asked - set(live))]
    for source, calls in sorted(refused.items()):
        total: dict[str, int] = {}
        for counts in calls.values():
            for code, n in counts.items():
                total[code] = total.get(code, 0) + n
        codes = ", ".join(f"{code} {n}" for code, n in sorted(total.items()))
        problems.append(f"the brokers of source {source} in engagement {name} refused {sum(total.values())} requests ({codes}); "
                        f"knight osint queries {name} names each lookup")
    for source, calls in sorted(lost.items()):
        plural = "lookup" if len(calls) == 1 else "lookups"
        problems.append(f"the broker report of {len(calls)} {plural} of source {source} in engagement {name} was lost, so its counts are unknown")
    for source, key_id in sorted((s, k) for s, k in live.items() if _is_keyed(s, keyed)):
        limit = max_days.get(key_id, osint.KEY_MAX_AGE_DAYS)
        added = osint.key_added_at(entries, source, key_id)
        if added is None:
            problems.append(f"the audit chain of engagement {name} gives no time key {key_id} of source {source} was added, "
                            f"so its lookups are refused {osint.KEY_TOO_OLD}; add a new one with {add}")
            continue
        age = at - added
        if age >= timedelta(days=limit):
            problems.append(f"key {key_id} of source {source} in engagement {name} is {age.days} days old, past its max age of "
                            f"{limit} days, so its lookups are refused {osint.KEY_TOO_OLD}; add a new one with {add}")
        elif age >= timedelta(days=osint.key_warn_days(limit)):
            problems.append(f"key {key_id} of source {source} in engagement {name} is {age.days} days old, and its lookups are "
                            f"refused from {limit} days; add a new one with {add}")
    return problems


def _note_max_age(data: dict[str, Any], max_days: dict[str, int]) -> None:
    """Keep the key max age a brokered start or a key_too_old refusal names for its key id, the later entry winning."""
    days = data.get("key_max_age_days")
    if isinstance(data.get("key_id"), str) and type(days) is int and 1 <= days <= 365:
        max_days[data["key_id"]] = days
