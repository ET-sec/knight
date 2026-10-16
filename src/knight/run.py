"""The run loop for one call: check it, run the tool, keep the output.

Order matters, and every step fails closed:

1. Load the tool profile and build the argument template. The approval binds
   the hash of that template, so the command that runs is the one approved.
2. Verify the approval, if the call carries one, and refuse a spent nonce.
   A batch approval over a signed plan (batch.py) is expanded here into the
   approval for this one call, with a nonce of its own.
3. In letter mode, check the owner's proof for the target (authorize.py):
   a DNS record, a file on the host, or an attestation for an address. The
   result goes into the verified scope for the gate, and every lookup into
   the audit chain. A run reuses an answer for recheck_minutes (five by default). After resolution, in
   letter mode, the address must also sit in an attested range.
   Ask the gate about the call by name, before any lookup of the target. A call
   that names a plan (`plan_sha256` and `rank`, from `knight plan
   --calls-out`) is then claimed against its recorded plan under the audit
   chain's write lock (decision.py); a refused claim is recorded. The gate
   never sees the plan reference, only `planned: true`, which the harness
   alone sets, so a standing approval or the autonomous level can cover
   exploit work only when a plan chose it.
4. Refuse exploit and capture work on a rootful container runtime unless the
   operator passed an override, which goes into the run record.
5. Resolve a hostname from inside the network the tool will use, without
   sending anything to the target, and ask the gate again with the address.
6. Spend the approval's nonce, start an egress guard whose firewall lets
   traffic reach only the approved address, then start the tool inside the
   guard's network: a container with no shell, the binary as entrypoint, no
   capabilities, a read-only root, a non-root user and memory, process and
   time limits.
7. Store the output under its SHA-256 and write a run record. Refusals are
   recorded too, with the gate's reasons.

Lab targets run on the lab's internal network; every other target runs on
the `knight-egress` bridge, behind the same per-call guard.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from collections.abc import Callable
from typing import Any

import ipaddress

from knight import approval, audit, authorize, batch, decision, doctor, gate, guard, images, lab, parse, passkey, profile

REQUIRED = ("engagement", "run_id", "lane", "tool", "target")
GATED_CLASSES = {"exploit", "capture"}
# What a failed call's record says failed (its `failure` field). Only the first two are the target's doing: the
# tool's own exit, and output the parser refused. The graph counts only those against an origin (graph.py).
FAILURES = ("tool_exit", "parser", "docker", "output_cap", "knight_timeout", "harness")
# docker run's own exit codes: the daemon failed (125), or the command could not be run (126) or found (127).
DOCKER_EXITS = (125, 126, 127)
MAX_OUTPUT = 64 * 1024 * 1024
ADDRESS = re.compile(r'<address addr="([0-9a-fA-F.:]+)" addrtype="ipv[46]"')


class RunError(Exception):
    """The call cannot run, for a reason the run record names."""


@dataclass
class Result:
    status: str  # "dry_run", "refused", "done", "failed" or "halted"
    call: dict[str, Any]
    reasons: list[str] = field(default_factory=list)
    argv: list[str] = field(default_factory=list)
    # Set only from the gate's stop_lane value: this call reached a flagged decoy.
    stop_lane: bool = False
    # Set only when the policy gate itself refused the call; an approval, a claim, a stopped lane and a tool error leave it unset.
    gate_refused: bool = False
    # The gate said the refusal is one the whole run shares (scope, halt, window, owner's proof).
    run_wide: bool = False
    evidence_sha256: str | None = None
    exit_code: int | None = None
    record: Path | None = None
    assets: list[dict[str, Any]] | None = None
    pages: list[dict[str, Any]] | None = None
    alerts: list[dict[str, Any]] | None = None


def knight_home() -> Path:
    return approval.default_ledger().parent


def _private_dir(path: Path) -> Path:
    """Create each missing level owner-only; mkdir's mode covers only the last one otherwise."""
    for level in reversed([path, *path.parents]):
        if not level.exists():
            # Another writer may create it between the check and the mkdir.
            level.mkdir(mode=0o700, exist_ok=True)
    return path


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def store_evidence(data: bytes) -> str:
    """Keep tool output under its SHA-256. Identical output is stored once."""
    digest = hashlib.sha256(data).hexdigest()
    path = _private_dir(knight_home() / "evidence") / digest
    if not path.exists():
        _write_private(path, data)
    return digest


def write_record(result: Result, extra: dict[str, Any]) -> Path:
    run_dir = _private_dir(knight_home() / "runs" / re.sub(r"[^A-Za-z0-9_.-]", "_", result.call["run_id"]))
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    path = run_dir / f"{stamp}-{result.call['tool']}-{result.status}.json"
    call = {k: v for k, v in result.call.items() if k != "approval"}
    body = {
        "time": stamp,
        "status": result.status,
        "call": call,
        "reasons": result.reasons,
        "argv": result.argv,
        "evidence_sha256": result.evidence_sha256,
        "exit_code": result.exit_code,
        "assets": result.assets,
        "pages": result.pages,
        # Only scanners that report alerts add the field, so every other record keeps its shape.
        **({"alerts": result.alerts} if result.alerts is not None else {}),
        **extra,
    }
    _write_private(path, (json.dumps(body, indent=2, sort_keys=True) + "\n").encode())
    audit.append(
        result.call["engagement"],
        "call",
        {
            "status": result.status,
            "run_id": result.call["run_id"],
            "lane": result.call["lane"],
            "tool": result.call["tool"],
            "profile": result.call.get("profile"),
            "target": result.call["target"],
            "resolved_address": result.call.get("resolved_address"),
            "args_sha256": result.call.get("args_sha256"),
            "reasons": result.reasons,
            "evidence_sha256": result.evidence_sha256,
            "record": path.name,
            "record_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "rootful_override": extra.get("rootful_override", False),
            "plan": extra.get("plan"),
            "claim_refused": extra.get("claim_refused", False),
            # A refusal at a flagged decoy stops its lane; refusals that only follow a stopped lane are marked too.
            "decoy": result.stop_lane,
            "lane_stopped": extra.get("lane_stopped", False),
            "run_stopped": extra.get("run_stopped", False),
            "approval_basis": extra.get("approval_basis"),
        },
    )
    return path


# IPv6 forms that carry an IPv4 address (the gate's translated_ranges, decision 0016), with the IPv4-mapped form.
CARRYING = [ipaddress.ip_network(r) for r in ("64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32", "::/96")]


def carried_ipv4(value: Any) -> ipaddress.IPv4Address | None:
    """The IPv4 address an IPv6 address carries (IPv4-mapped, NAT64, 6to4, Teredo, IPv4-compatible), or None.

    The gate refuses every one of these forms except IPv4-mapped; this reading lets a check compare them.
    The local NAT64 prefix is read as a /96, its common use.
    """
    try:
        ip = ipaddress.ip_address(str(value))
    except ValueError:
        return None
    if ip.version == 4:
        return None
    if ip.ipv4_mapped:
        return ip.ipv4_mapped
    if ip.sixtofour:
        return ip.sixtofour
    if ip.teredo:
        return ip.teredo[1]
    if any(ip in net for net in CARRYING) and int(ip) > 1:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


def same_address(a: Any, b: Any) -> bool:
    """True when both are the same IP address, an IPv6 address that carries an IPv4 address counting as that IPv4 address."""
    try:
        x, y = ipaddress.ip_address(str(a)), ipaddress.ip_address(str(b))
    except ValueError:
        return False
    return (carried_ipv4(x) or x) == (carried_ipv4(y) or y)


def foreign_addresses(records: list[dict[str, Any]], approved: str) -> list[str]:
    """Addresses parsed records name other than the one the gate approved, sorted; empty when all match."""
    return sorted({str(r.get("address")) for r in records if "address" in r and not same_address(r.get("address"), approved)})


def foreign_origins(records: list[dict[str, Any]], target: str, approved: str, origin: dict[str, Any]) -> list[str]:
    """Origins parsed alerts name other than the call's own, sorted; empty when all match.

    The call's own origin is its target or the address the gate approved, on the scheme and port its typed inputs gave.
    """
    name = gate_canonical(target)
    out = set()
    for r in records:
        host_ok = str(r.get("host")) == name or same_address(r.get("host"), approved)
        if not host_ok or (r.get("scheme"), r.get("port")) != (origin.get("scheme"), origin.get("port")):
            out.add(f"{r.get('scheme')}://{r.get('host')}:{r.get('port')}")
    return sorted(out)


def lab_subnets() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    docker = shutil.which("docker")
    if docker is None:
        return []
    proc = subprocess.run(
        [docker, "network", "inspect", lab.NETWORK, "--format", "{{range .IPAM.Config}}{{.Subnet}} {{end}}"],
        capture_output=True, text=True, check=False,
    )
    return [ipaddress.ip_network(s) for s in proc.stdout.split()] if proc.returncode == 0 else []


def network_for(target: str) -> str:
    """Lab names and lab addresses use the internal lab network; everything else the egress bridge."""
    name = gate_canonical(target)
    if name.endswith(".lab.test"):
        return lab.NETWORK
    if gate.is_ip_literal(name) and any(ipaddress.ip_address(name) in net for net in lab_subnets()):
        return lab.NETWORK
    return guard.EGRESS_NETWORK


def gate_canonical(t: str) -> str:
    return t.lower().rstrip(".")


def container_argv(prof: profile.Profile, argv: list[str], network: str, name: str, run_id: str, engagement: str, lane: str = "", image: str | None = None) -> list[str]:
    docker = shutil.which("docker")
    if docker is None:
        raise RunError("`docker` is not on PATH")
    cmd = [
        docker, "run", "--rm", "--name", name,
        "--label", f"knight.run={run_id}",
        "--label", f"knight.engagement={engagement}",
        "--label", f"knight.lane={lane}",
        "--network", network,
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true",
        "--read-only", "--tmpfs", f"/tmp:rw,noexec,nosuid,size={prof.tmp_mb}m",
        "--user", "65534:65534",
        "--memory", str(prof.data.get("memory", "512m")),
        "--pids-limit", str(prof.data.get("pids", 128)),
        "--cpus", "1",
    ]
    for cap in prof.data.get("capabilities") or []:
        cmd += ["--cap-add", cap]
    # The binary is the entrypoint and argv[1:] its arguments: no shell parses them.
    return cmd + ["--entrypoint", prof.binary, image or prof.image, *argv[1:]]


MAX_STDERR = 1024 * 1024


def _capture(cmd: list[str], name: str, timeout: int) -> subprocess.CompletedProcess[bytes]:
    """Run a container and read at most MAX_OUTPUT + 1 bytes of stdout and MAX_STDERR of stderr.

    A tool that writes more is killed as soon as it passes the limit, so a
    compromised or hostile tool cannot make Knight hold more than the caps in
    memory. The extra byte lets the caller see that stdout went over.
    """
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    killed = threading.Event()

    def read(stream: Any, limit: int, out: bytearray) -> None:
        while chunk := stream.read(65536):
            room = limit - len(out)
            if room > 0:
                out.extend(chunk[:room])
            if len(chunk) > room and not killed.is_set():
                killed.set()
                subprocess.run([cmd[0], "kill", name], capture_output=True, check=False)

    out, err = bytearray(), bytearray()
    readers = [threading.Thread(target=read, args=(proc.stdout, MAX_OUTPUT + 1, out), daemon=True), threading.Thread(target=read, args=(proc.stderr, MAX_STDERR, err), daemon=True)]
    for r in readers:
        r.start()
    try:
        code = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise
    for r in readers:
        r.join()
    return subprocess.CompletedProcess(cmd, code, bytes(out), bytes(err))


def _container(cmd: list[str], name: str, timeout: int) -> subprocess.CompletedProcess[bytes]:
    try:
        return _capture(cmd, name, timeout)
    except subprocess.TimeoutExpired as exc:
        subprocess.run([cmd[0], "kill", name], capture_output=True, check=False)
        raise RunError(f"tool did not finish in {timeout} seconds and was killed") from exc


def resolver(prof: profile.Profile) -> profile.Profile:
    """The profile whose list scan resolves names for this one: its own, or the scout lane's nmap."""
    return prof if "resolve_argv" in prof.data else profile.load("scout", "nmap")


def resolve(prof: profile.Profile, target: str, network: str, run_id: str, engagement: str, image: str | None = None) -> str:
    """Resolve a hostname inside the tool's network with a list scan, which sends nothing to the target.

    A profile without its own resolve step resolves with the scout lane's nmap list scan. `image` is the
    resolver's image when the caller already built or found it.
    """
    if gate.is_ip_literal(target):
        return target
    prof = resolver(prof)
    if network == guard.EGRESS_NETWORK:
        guard.ensure_egress_network()
    name = f"knight-resolve-{secrets.token_hex(4)}"
    # execute() passes the image it built or found before any claim, so resolving never starts a build.
    proc = _container(container_argv(prof, prof.resolve_argv(target), network, name, run_id, engagement, image=image), name, 60)
    found = ADDRESS.findall(proc.stdout.decode("utf-8", "replace"))
    if proc.returncode != 0 or not found:
        raise RunError(f"cannot resolve {target!r} on the {network} network")
    return found[0]


def execute(
    call: dict[str, Any],
    verified_scope: dict[str, Any],
    public_key: Path,
    approval_doc: dict[str, Any] | None = None,
    ledger_path: Path | None = None,
    allow_rootful: bool = False,
    dry_run: bool = False,
    lane_stopped: Callable[[], str | None] | None = None,
    batch_doc: dict[str, Any] | None = None,
    prover: authorize.Prover | None = None,
    run_stopped: Callable[[], str | None] | None = None,
) -> Result:
    """Check and run one call. `lane_stopped`, when given, returns why the call's lane was stopped, or None.

    `run_stopped`, when given, returns why the whole run stopped (paused as likely injection, or its run
    credential revoked or expired), or None. Both are asked just before the guard starts and again just
    before the tool starts, so a call that passed its checks before the stop never starts its tool.
    `prover` holds the run's owner proofs; without one the call checks them afresh, as a new run does.
    """
    if approval_doc is not None and batch_doc is not None:
        raise RunError("give a call its own approval or a batch approval, not both")
    # Fields only the harness may set; a caller's value is discarded.
    call = {k: v for k, v in call.items() if k not in ("approval", "resolved_address", "planned", "egress_port")}
    try:
        # The plan reference is the harness's business; the gate never sees it.
        ref = decision.plan_ref(call)
    except decision.DecisionError as exc:
        raise RunError(str(exc)) from exc
    call.pop("plan_sha256", None)
    call.pop("rank", None)
    # One form for "no profile", so the claim, a batch item and the gate all agree.
    if call.get("profile") in ("", None):
        call.pop("profile", None)
    elif not isinstance(call["profile"], str):
        raise RunError(f"call profile {call['profile']!r} must be a profile name")
    signed_scope = verified_scope
    missing = [f for f in REQUIRED if not isinstance(call.get(f), str) or not call[f]]
    if missing:
        raise RunError(f"call is missing {', '.join(missing)}")
    for key in ("engagement", "run_id"):
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", call[key]) or call[key] in (".", ".."):
            raise RunError(f"call {key} {call[key]!r} must be letters, digits, dot, dash or underscore")
    # A halt file overrides the signed scope's initial value.
    verified_scope = audit.apply_halt(verified_scope)
    inputs = call.get("inputs") or {}
    if not isinstance(inputs, dict):
        raise RunError("call inputs must be a mapping")
    rate = (verified_scope.get("limits") or {}).get("requests_per_second_per_target", profile.DEFAULT_RATE)
    if not isinstance(rate, int) or isinstance(rate, bool) or not 1 <= rate <= 10000:
        raise RunError(f"scope limits.requests_per_second_per_target {rate!r} is not a whole number from 1 to 10000")
    slots = {"target": call["target"], "limits.requests_per_second_per_target": str(rate)}
    try:
        # The file for the catalog profile the gate classes, so the command that runs is the one the gate judged.
        prof = profile.load(call["lane"], call["tool"], catalog_profile=call.get("profile"))
        template = prof.argv(inputs, slots)
        # A one-port profile reaches the port its typed input names, and only that port: the gate checks it and the guard opens it.
        egress_port = prof.egress_port(inputs)
        values = prof.values(inputs)
    except profile.ProfileError as exc:
        result = Result("refused", call, reasons=[str(exc)])
        if not dry_run:
            result.record = write_record(result, {"plan": ref})
        return result
    digest = profile.args_sha256(template)
    if call.get("args_sha256") not in (None, digest):
        raise RunError("call args_sha256 does not match the profile's arguments for these inputs")
    call["args_sha256"] = digest
    if egress_port is not None:
        call["egress_port"] = egress_port
    extra: dict[str, Any] = {"image": prof.data.get("image") or f"build:{prof.data.get('build')}", "profile_id": prof.data.get("id"), "plan": ref}
    if dry_run:
        return Result("dry_run", call, argv=template)
    # The gate has no network, so the harness checks the owner's proof and hands the gate the result.
    prover = prover or authorize.Prover()
    verified_scope = prover.attach(verified_scope, call["target"])

    def refuse(reasons: list[str], stop_lane: bool = False, by_gate: bool = False, run_wide: bool = False) -> Result:
        result = Result("refused", call, reasons=reasons, argv=template, stop_lane=stop_lane, gate_refused=by_gate, run_wide=run_wide)
        result.record = write_record(result, extra)
        return result

    ledger = approval.Ledger(ledger_path or approval.default_ledger())
    spend: dict[str, Any] | None = None
    from_batch = False
    try:
        if approval_doc is not None:
            try:
                call["approval"] = approval.verify(approval_doc, call, verified_scope.get("operator"), public_key, verified_scope)
            except approval.ApprovalError as exc:
                return refuse([str(exc)])
            spend = approval_doc
        elif batch_doc is not None and ref is not None:
            # A batch speaks only for its plan's calls; an off-plan call in the same file runs on its own terms.
            try:
                call["approval"] = batch.expand(batch_doc, call, ref, verified_scope.get("operator"), public_key, verified_scope)
            except batch.BatchError as exc:
                return refuse([str(exc)])
            spend = call["approval"]
            from_batch = True
        if spend is not None and ledger.is_spent(spend["nonce"]):
            return refuse([f"approval nonce {spend['nonce']} was already used"])
        if ref is not None:
            # Set here and nowhere else; the claim below refuses a call its plan did not choose.
            call["planned"] = True
            if "approval" not in call:
                # A rank its recorded plan lists as waiting for a signature, checked against the audit chain:
                # plan bookkeeping, refused before the gate like a claim, so it never reads as injection.
                waiting = decision.awaiting_signature(call, ref, verified_scope)
                if waiting:
                    extra["claim_refused"] = True
                    return refuse([waiting])
        verdict = gate.ask(call, verified_scope)
        if not verdict.allow:
            return refuse(verdict.reasons, verdict.stop_lane, by_gate=True, run_wide=verdict.run_wide)
        # Images next: after the gate says yes by name, so a refused call never builds anything, and before
        # any claim or spend, so a build that fails costs nothing. A build can take minutes; the halt and
        # lane stop are checked again after the guard is up.
        # A hostname is resolved by a list scan in the resolver's image (nmap's for a profile with no resolve
        # step of its own), and nmap is built from a folder too, so that image is ready here as well.
        try:
            image = prof.image
            resolve_image = None
            if not gate.is_ip_literal(call["target"]):
                found = resolver(prof)
                resolve_image = image if found is prof else found.image
            guard.ensure_image()
        except (images.ImageError, guard.GuardError, profile.ProfileError) as exc:
            return refuse([str(exc)])
        extra["image"] = image
        if resolve_image:
            extra["resolve_image"] = resolve_image
        try:
            network = network_for(call["target"])
        except RunError as exc:
            return refuse([str(exc)])
        # A run paused or stopped while this call was checked or its image built: no claim, no approval spent.
        halted_why = run_stopped() if run_stopped else None
        if halted_why:
            extra["run_stopped"] = True
            return refuse([halted_why])
        if ref is not None:
            try:
                # After the approval and the first gate check, so a call they refuse spends no claim;
                # under the chain's write lock, so one plan record's job runs once.
                expect = batch_doc.get("plan_entry") if batch_doc is not None else None
                claimed = decision.claim(call, ref, signed_scope, expect_entry=expect if type(expect) is int else None)
            except decision.DecisionError as exc:
                # A plan's bookkeeping refused this call, not the policy, so a run credential does not count it.
                extra["claim_refused"] = True
                return refuse([str(exc)])
            # The plan record the claim was checked against, so the attempt log ties the call to it.
            extra["plan"] = {**ref, "entry": claimed["data"]["plan_entry"]}
        if prof.tool_class in GATED_CLASSES:
            runtime = doctor.rootless()
            if runtime.status != doctor.OK:
                if not allow_rootful:
                    return refuse([f"{prof.tool_class} class work needs a rootless runtime: {runtime.detail}"])
                extra["rootful_override"] = True
        try:
            address = resolve(prof, call["target"], network, call["run_id"], call["engagement"], resolve_image)
        except RunError as exc:
            return refuse([str(exc)])
        call["resolved_address"] = address
        # A name's owner can point it anywhere, so in letter mode the address needs its own attested range.
        verified_scope = prover.attach_address(verified_scope, address)
        verdict = gate.ask(call, verified_scope)
        if not verdict.allow:
            return refuse(verdict.reasons, verdict.stop_lane, by_gate=True, run_wide=verdict.run_wide)
        # What let the call through, so the attempt log lists work that ran without a signature for it.
        extra["approval_basis"] = verdict.approval_basis
        if verdict.approval_basis == "signed" and from_batch:
            # One signature over the plan, not one over this call: the log keeps the difference.
            extra["approval_basis"] = "batch"
        if spend is not None:
            # Who signed, with what, and a hash of the whole signature object (decision 0013).
            signer = dict(call["approval"].get("signer") or {})
            try:
                # The passkey settings in force, recorded again when they changed since the last record.
                # Before the spend: a settings file that cannot be read refuses the call and leaves the approval unspent.
                passkey.record_policy(call["engagement"], passkey.settings(), force=signer.get("kind") == passkey.WEBAUTHN)
            except (passkey.PasskeyError, audit.AuditError) as exc:
                return refuse([str(exc)])
            try:
                # The INSERT is atomic, so of two runs racing on one approval exactly one wins.
                ledger.spend(spend)
            except approval.ApprovalError as exc:
                return refuse([str(exc)])
            batch_nonce = spend["batch"]["nonce"] if from_batch else None
            warning = passkey.note_counter(signer)
            if warning:
                signer["counter_warning"] = warning
            audit.append(call["engagement"], "approval_spent", {"nonce": spend["nonce"], "batch": batch_nonce, "run_id": call["run_id"], "tool": call["tool"], "target": call["target"], "plan": extra.get("plan"), "signer": signer})
    finally:
        ledger.close()

    argv = prof.argv(inputs, {**slots, "resolved_ip": address})
    if audit.halted(call["engagement"]):
        return refuse(["engagement halted by kill switch before the tool started"])
    # The last check before anything reaches the network: a run or lane stopped while this call waited does not start.
    halted_why = run_stopped() if run_stopped else None
    if halted_why:
        # The stop was decided once, by the run; this call only follows it.
        extra["run_stopped"] = True
        return refuse([halted_why])
    stopped_why = lane_stopped() if lane_stopped else None
    if stopped_why:
        # The decoy stop was counted once, at the call that reached the decoy; this one only follows it.
        extra["lane_stopped"] = True
        return refuse([stopped_why])
    name = f"knight-{secrets.token_hex(6)}"
    guard_name = f"{name}-guard"
    try:
        guard.start(address, network, guard_name, call["run_id"], call["engagement"], call["lane"], port=egress_port)
    except guard.GuardError as exc:
        return refuse([str(exc)])
    extra["egress"] = {"network": network, "allowed": address, "port": egress_port}
    # Starting the guard can take a while; a halt, a run stop or a lane stop in that time still stops the tool.
    halted_why = run_stopped() if run_stopped else None
    stopped_why = lane_stopped() if lane_stopped else None
    if audit.halted(call["engagement"]) or halted_why or stopped_why:
        guard.stop(guard_name)
        extra["run_stopped"] = bool(halted_why)
        extra["lane_stopped"] = bool(stopped_why) and not halted_why
        return refuse([halted_why or stopped_why or "engagement halted by kill switch before the tool started"])
    started = time.monotonic()
    try:
        proc = _container(
            container_argv(prof, argv, f"container:{guard_name}", name, call["run_id"], call["engagement"], call["lane"], image),
            name,
            prof.timeout_seconds,
        )
    except RunError as exc:
        result = Result("failed", call, reasons=[str(exc)], argv=argv)
        # Knight killed the container at the profile's timeout, or could not run it: neither is the target's doing.
        extra["failure"] = "knight_timeout" if isinstance(exc.__cause__, subprocess.TimeoutExpired) else "harness"
        result.record = write_record(result, extra)
        return result
    finally:
        guard.stop(guard_name)
    extra["seconds"] = round(time.monotonic() - started, 3)
    stopped_why = lane_stopped() if lane_stopped else None
    if audit.halted(call["engagement"]) or stopped_why:
        why = "the engagement was halted while the tool ran; its container was killed" if not stopped_why else f"{stopped_why}; this call's container was killed"
        result = Result("halted", call, reasons=[why], argv=argv, exit_code=proc.returncode)
        if proc.stdout:
            result.evidence_sha256 = store_evidence(proc.stdout[:MAX_OUTPUT])
        result.record = write_record(result, extra)
        return result
    if len(proc.stdout) > MAX_OUTPUT:
        result = Result("failed", call, reasons=[f"output larger than {MAX_OUTPUT} bytes was discarded"], argv=argv, exit_code=proc.returncode)
        extra["failure"] = "output_cap"
        result.record = write_record(result, extra)
        return result
    result = Result("done" if proc.returncode == 0 else "failed", call, argv=argv, exit_code=proc.returncode)
    result.evidence_sha256 = store_evidence(proc.stdout)
    if proc.stderr:
        extra["stderr_sha256"] = store_evidence(proc.stderr)
    if proc.returncode != 0:
        # 137 is SIGKILL: a tool over its memory limit, or one Knight killed for too much output.
        hint = " (killed: usually its memory limit, or output over the cap)" if proc.returncode == 137 else ""
        result.reasons = [f"tool exited with {proc.returncode}{hint}"]
        extra["failure"] = "docker" if proc.returncode in DOCKER_EXITS else "tool_exit"
    elif prof.data.get("parser"):
        try:
            records = parse.parse(prof.data["parser"], proc.stdout)
        except parse.ParseError as exc:
            result.status = "failed"
            result.reasons = [f"parser refused the output: {exc}"]
            extra["failure"] = "parser"
        else:
            # The planner refers to hosts by the in-scope name, the gate approved the address.
            named = [{"target": call["target"], **r} for r in records]
            foreign = foreign_addresses(records, address)
            if parse.RECORD_FIELD.get(prof.data["parser"]) == "pages":
                result.pages = named
            elif parse.RECORD_FIELD.get(prof.data["parser"]) == "alerts":
                origin = {"scheme": values.get("scheme"), "port": values.get("port")}
                extra["origin"] = origin
                others = foreign_origins(records, call["target"], address, origin)
                if others:
                    # An alert about another host or port speaks for a place this call never reached, so the report is the target's word alone.
                    result.status = "failed"
                    extra["failure"] = "parser"
                    result.reasons = [f"the scanner's report names {', '.join(others[:3])}, an origin the gate did not approve for this call; nothing from it is used"]
                else:
                    result.alerts = named
            elif foreign:
                # Output that names another address speaks for a host this call never touched, so it is the target's word alone.
                result.status = "failed"
                extra["failure"] = "parser"
                result.reasons = [f"the tool's output names {', '.join(foreign[:3])}, an address the gate did not approve for this call; nothing from it is used"]
            else:
                result.assets = named
    result.record = write_record(result, extra)
    return result


def pages(run_id: str) -> list[dict[str, Any]]:
    """Every page a run's finished crawls recorded, one per target and path, latest first wins."""
    run_dir = knight_home() / "runs" / re.sub(r"[^A-Za-z0-9_.-]", "_", run_id)
    if not run_dir.is_dir():
        raise RunError(f"no records for run {run_id!r}; check the run id with knight audit attempts")
    merged: dict[tuple[Any, ...], dict[str, Any]] = {}
    for path in sorted(run_dir.glob("*-done.json")):
        for page in json.loads(path.read_text()).get("pages") or []:
            merged[(page["target"], page["path"])] = page
    return [merged[k] for k in sorted(merged)]


def assets(run_id: str) -> list[dict[str, Any]]:
    """The asset inventory for a run: every parsed record from its finished calls, merged per port as the graph merges them."""
    run_dir = knight_home() / "runs" / re.sub(r"[^A-Za-z0-9_.-]", "_", run_id)
    if not run_dir.is_dir():
        raise RunError(f"no records for run {run_id!r}; check the run id with knight audit attempts")
    merged: dict[tuple[Any, ...], dict[str, Any]] = {}
    for path in sorted(run_dir.glob("*-done.json")):
        for asset in json.loads(path.read_text()).get("assets") or []:
            key = (asset["address"], asset["protocol"], asset["port"])
            old = merged.get(key, {})
            merged[key] = parse.merge_port(old, asset, sorted(set(old) | set(asset)))
    return [merged[k] for k in sorted(merged, key=lambda k: (k[0], k[1], k[2]))]
