"""`knight doctor`: is this machine ready to run Knight?

Each check returns ok, warn or fail with one line of detail. A fail means a
part Knight needs is missing or unsafe; a warn means something to fix before
real work that does not block a look around. Doctor never starts, stops or
changes anything.
"""

from __future__ import annotations

import json
import shutil
import stat
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from knight import approval, confine, lab, passkey
from knight.gate import repo_root

OK, WARN, FAIL = "ok", "warn", "fail"


@dataclass(frozen=True)
class Check:
    name: str
    status: str
    detail: str


def _run(argv: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None


def python() -> Check:
    v = sys.version_info
    status = OK if v >= (3, 11) else FAIL
    return Check("python", status, f"{v.major}.{v.minor}.{v.micro}")


def opa() -> Check:
    path = shutil.which("opa")
    if path is None:
        return Check("opa", FAIL, "Open Policy Agent (`opa`) is not on PATH; the gate cannot run")
    proc = _run([path, "version"])
    first = proc.stdout.splitlines()[0] if proc and proc.stdout else "version unknown"
    return Check("opa", OK, first.replace("Version: ", "v"))


def gate_tests(root: Path | None = None) -> Check:
    """Run the gate's own tests against the real catalog, so a broken policy is caught here."""
    path = shutil.which("opa")
    if path is None:
        return Check("gate tests", FAIL, "skipped: no opa")
    root = root or repo_root()
    proc = _run([path, "test", str(root / "policy"), str(root / "catalog"), str(root / "examples" / "scope")], 120)
    if proc is None:
        return Check("gate tests", FAIL, "opa test did not finish")
    last = (proc.stdout.strip().splitlines() or ["no output"])[-1]
    return Check("gate tests", OK if proc.returncode == 0 else FAIL, last)


def docker() -> Check:
    path = shutil.which("docker")
    if path is None:
        return Check("docker", FAIL, "`docker` is not on PATH; the lab and lanes need it")
    proc = _run([path, "info", "--format", "{{json .}}"], 20)
    if proc is None or proc.returncode != 0:
        return Check("docker", FAIL, "the Docker daemon is not answering; start it and run doctor again")
    info = json.loads(proc.stdout)
    return Check("docker", OK, f"server {info.get('ServerVersion', 'unknown')}")


def rootless() -> Check:
    """Exploit work needs a rootless runtime (decision 0007); doctor reports which one this is."""
    path = shutil.which("docker")
    proc = _run([path, "info", "--format", "{{json .SecurityOptions}}"], 20) if path else None
    if proc is None or proc.returncode != 0:
        return Check("rootless runtime", FAIL, "cannot ask the Docker daemon")
    if any("rootless" in opt for opt in json.loads(proc.stdout) or []):
        return Check("rootless runtime", OK, "rootless")
    return Check(
        "rootless runtime",
        WARN,
        "rootful; recon and the lab run here, but exploit class work needs a rootless runtime (decision 0007)",
    )


def lab_health() -> Check:
    if not lab.compose_file().exists():
        return Check("lab", FAIL, f"{lab.compose_file()} is missing")
    try:
        services = lab.status()
    except lab.LabError as exc:
        return Check("lab", FAIL, str(exc))
    if not services:
        return Check("lab", WARN, "not running; `knight lab up` starts it")
    bad = {name: h for name, h in services.items() if h != "healthy"}
    if bad:
        return Check("lab", FAIL, ", ".join(f"{n} is {h}" for n, h in sorted(bad.items())))
    return Check("lab", OK, f"{', '.join(sorted(services))} healthy at juice-shop.lab.test")


def _private(path: Path) -> bool:
    return stat.S_IMODE(path.stat().st_mode) & 0o077 == 0


def state_dir() -> Check:
    """Knight's state (spent approvals today) must be readable by its owner only."""
    ledger = approval.default_ledger()
    home = ledger.parent
    if not home.exists():
        return Check("state", OK, f"{home} will be created owner-only on first use")
    loose = [str(p) for p in (home, ledger) if p.exists() and not _private(p)]
    if loose:
        return Check("state", FAIL, f"readable by others: {', '.join(loose)}; run chmod go-rwx on each")
    return Check("state", OK, f"{home} is owner-only")


def signing_key(path: Path) -> Check:
    if not path.exists():
        return Check("signing key", FAIL, f"{path} does not exist")
    if not _private(path):
        return Check("signing key", FAIL, f"{path} is readable by others; run chmod 600 {path}")
    return Check("signing key", OK, f"{path} is owner-only")


def passkeys() -> Check:
    """Whether any engagement pins passkey approvers, and the mode's rule. A passkey is never a failure in solo or team mode."""
    try:
        current = passkey.settings()
        pins = passkey.read_pins()
    except passkey.PasskeyError as exc:
        return Check("passkeys", FAIL, str(exc))
    if pins:
        return Check("passkeys", OK, f"{len(pins)} engagement(s) pin passkey approvers ({current.mode} mode)")
    if current.required:
        return Check("passkeys", WARN, f"{current.mode} mode requires a passkey on every scope; add one with knight approver add")
    return Check("passkeys", OK, "none enrolled; optional, knight approver add sets one up, Knight works fully without it, and nothing about you leaves this machine")


def _re_instance() -> tuple[dict | None, Check | None]:
    """The knight-re instance when it is running, or the check that says why it cannot be used."""
    if sys.platform != "darwin":
        return None, Check("knight-re", OK, "not macOS; artifact calls need the knight-re VM, which is built for macOS hosts")
    try:
        inst = confine.instance()
    except confine.ConfineError as exc:
        return None, Check("knight-re", WARN, f"{exc}; artifact calls are refused until knight-re runs")
    if inst is None:
        return None, Check("knight-re", WARN, "not created; vm/knight-re.sh create, build, then start (artifact calls are refused until then)")
    problems = confine.config_problems(inst)
    if problems:
        return None, Check("knight-re", FAIL, "; ".join(problems))
    if inst.get("status") != "Running":
        return None, Check("knight-re", WARN, f"{inst.get('status', 'unknown').lower()}; vm/knight-re.sh start runs it confined")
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
               "build": "it runs under the build profile, which allows the internet; restart it with vm/knight-re.sh start"}
        return Check("knight-re", FAIL, why.get(profile, "the host agent's sandbox profile cannot be identified"))
    try:
        problems = (confine.profile_problems(inst) + confine.master_problems(inst)
                    + confine.listener_problems(inst) + confine.log_problems(inst))
    except confine.ConfineError as exc:
        return Check("knight-re", FAIL, str(exc))
    if problems:
        return Check("knight-re", FAIL, "; ".join(problems) + "; restart it with vm/knight-re.sh start")
    if not confine.guest_alive(inst):
        return Check("knight-re", FAIL, "limactl says it runs but the guest does not answer; vm/knight-re.sh stop, then start")
    if confine.docker_desktop_vm_running():
        return Check("knight-re", FAIL, "Docker Desktop's VM runs beside knight-re; quit it (both do not fit in memory)")
    if confine.filevault_on() is not True:
        return Check("knight-re", FAIL, "FileVault is not on; artifact calls need it")
    return Check("knight-re", OK, RE_VM_OK)


def re_runtimes() -> Check:
    """The runtimes inside knight-re: runc and runsc, runsc on systrap with no flag that drops limits."""
    inst, early = _re_instance()
    if early is not None:
        return Check("re runtimes", early.status if early.status != FAIL else WARN, "skipped: knight-re is not usable")
    assert inst is not None
    try:
        info = confine.docker_info(inst)
    except confine.ConfineError as exc:
        return Check("re runtimes", FAIL, str(exc))
    problems = confine.runtime_problems(info)
    names = sorted(n for n in (info.get("Runtimes") or {}) if n in ("runc", "runsc"))
    if problems:
        return Check("re runtimes", FAIL, "; ".join(problems))
    return Check("re runtimes", OK, f"[{', '.join(names)}], runsc systrap, logs off, docker {info.get('ServerVersion', 'unknown')}")


def run_all(key: Path | None = None) -> list[Check]:
    checks: list[Callable[[], Check]] = [python, opa, gate_tests, docker, rootless, lab_health, state_dir, passkeys, re_vm, re_runtimes]
    if key is not None:
        checks.append(lambda: signing_key(key))
    return [check() for check in checks]
