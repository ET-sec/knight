"""The `knight` command.

It covers making a signing key, signing and
verifying a scope, signing an approval for one exact call, asking the gate
about one call against a verified scope and approval, starting and
stopping the bundled lab, checking the machine with `knight doctor`,
running checked calls with `knight run`, the owner's proof of
authorization with `knight authorize token`, `record` and `check`,
showing the attack graph, listing candidate findings with `knight findings`,
replaying them and recording a verdict for each with `knight verify`,
writing the findings report from the audit chain with `knight report
render` (which records each report in the chain), checking one
against the chain with `knight report lint`, signing both tiers as the
tester of record with `knight report sign`, ranking the next jobs with `knight plan` (which records each plan in the
audit chain), the kill switch, settling the calls a dead process left open
with `knight reconcile`, reading the audit chain with `knight
audit verify`, `show`, `decisions` and `attempts`, judging each finished call against a host sensor's alerts with
`knight joust ingest`, which reads a Falco output file and records a pull entry and a verdict for each call the pull can judge, and listing the newest
verdicts with `knight joust show`, writing them as a MITRE Adversarial Tactics, Techniques, and Common Knowledge
(ATT&CK) Navigator layer with `knight joust navigator`, scoring one adversary profile's techniques against them with
`knight joust score`, writing the calls as a comma separated values (CSV) activity
log with `knight audit attempts --format csv`, reading the scheduler's records of one call with `knight sched
explain` and `replay`, and the osint lane's
passive lookups with `knight osint run`, `list` and `queries`, with the sealed
application programming interface (API)
keys of the sources that take one kept by `knight osint key add`, `list` and
`remove`. Of these
only `knight run`, `knight verify` and `knight osint run` start a container
themselves; `knight run --detach` and `knight continue` leave that to knightd,
which runs the calls they hand it or let go.

`knight run --detach` hands a calls file to knightd, the daemon of this Knight home, starting it when none runs;
`knight status` reads the queue knightd keeps, read only, with the in-flight files the running calls leave
(observe.py), and `knight pause` and `knight continue` steer an
engagement's place in it. `knight run --detach` verifies nothing itself before it submits, so it records none of the
passkey state a foreground run records when it verifies the scope; knightd verifies read only, and refuses a scope
that still needs that state (`scope_unrecorded`) until `knight scope verify` records it.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import errno
import functools
import hashlib
import io
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import warnings
from collections.abc import Callable
from pathlib import Path
from typing import Any, NoReturn

import getpass

from knight import __version__, accounts, accountsource, anchor, approval, artifacts, audit, authorize, batch, binding, buckets, callback, campaign, ci, commit, commitsvc, control, coverage, credential, daemons, deadman, decide, decision, defender, demo, dispatch, dnsnames, doctor, estimate, eventlog, events, failure, findings, gate, graph, guard, images, imagescan, intake, joust, keystore, knightd, lab, layout, loot, notes, observe, onekey, opa, osint, parse, parsers, passkey, paths, plan, profile, queuestore, ranges, reconcile, records, report, run, sandbox, sarif, schedjournal, scope, screen, services, supply, tokens, toolkey, tools, verifier
from knight.output import terminal as t
from knight.verify import VerifyError


def _upgrade_check(args: argparse.Namespace, wanting: list[tuple[str, list[dict[str, Any]]]]) -> Callable[[Any], str | None]:
    """What `knight scope keygen --upgrade` asks with the new pair before the key files change: no engagement that takes
    a signer_pair entry is halted or under a legal hold, and the operator the entries name is given."""

    def check(pair: Any) -> str | None:
        stopped = []
        for name, chain in wanting:
            hold = audit.hold_under(chain, pair)
            if audit.halt_there(name):
                stopped.append(f"engagement {name} is halted")
            elif hold is not None:
                stopped.append(f"engagement {name} is under a legal hold set at audit chain entry {hold.get('seq')}")
        if stopped:
            return ("; ".join(stopped) + ". Each would take a signer_pair entry now. Lift the halt (knight resume), release the hold "
                    "(knight engagement hold release) or close the engagement (knight engagement close) with the Knight release that "
                    "signed with your Ed25519 key alone, since this one signs those with the pair; then run knight scope keygen "
                    "--upgrade again. The key files are unchanged")
        if wanting and not args.operator:
            names = ", ".join(name for name, _ in wanting)
            return (f"the upgrade writes a signer_pair entry, which names the operator, in engagement {names}: give --operator "
                    "NAME, the operator your scopes name. The key files are unchanged")
        return None

    return check


def _upgrade_entries(args: argparse.Namespace, pair: Any, wanting: list[tuple[str, list[dict[str, Any]]]], broken: list[tuple[str, str]]) -> int:
    """Write the signer_pair entry that says history true in each engagement that takes one, once the key files hold
    the pair, so each engagement's history signed by Ed25519 alone ends there. Each
    is signed with `pair`, the private pair the upgrade has just written, under the chain's lock and against the chain
    the lock holds, whether or not the anchor pins the pair yet. A chain that does not verify takes none, and is named.

    An append that fails for the chain's lock or for the disk is tried once more, since no later command writes the
    entry: the key files hold the pair now, and a second upgrade is refused. Failing again, the engagement is named
    and the command exits 1. A refusal by the check, a closed engagement or a chain that holds a
    signer_pair entry already, is not tried again."""
    status = 0

    def marker(name: str, data: dict[str, Any]) -> Callable[[list[dict[str, Any]]], str | None]:
        def none_yet(chain: list[dict[str, Any]]) -> str | None:
            if any(e.get("kind") == audit.SIGNER_PAIR for e in chain):
                return "its audit chain already holds a signer_pair entry"
            data.update(audit.pair_data(name, args.operator, pair, history=True, follows=audit.pair_follows(chain)))
            return None

        return audit.not_closed(name, none_yet)

    for name, _ in wanting:
        entry: dict[str, Any] | None = None
        why = ""
        for _try in range(2):
            data: dict[str, Any] = {}
            try:
                entry = audit.append(name, audit.SIGNER_PAIR, data, check=marker(name, data))
                break
            except (OSError, audit.LockTimeout) as exc:
                why = f", tried twice: {t(str(exc))}"
            except audit.AuditError as exc:
                why = f": {t(str(exc))}"
                break
        if entry is None:
            print(f"knight scope keygen --upgrade: engagement {name} took no signer_pair entry{why}; the first statement "
                  "the pair signs into it writes one that says history false, so its Ed25519 history no longer counts", file=sys.stderr)
            status = 1
            continue
        print(f"wrote the signer_pair entry at audit chain entry {entry['seq']} of engagement {name}")
    for name, why in broken:
        print(f"knight scope keygen --upgrade: the audit chain of engagement {name} does not verify ({t(why)}), so it took no signer_pair "
              "entry that keeps its history; the first statement the pair signs into it once it verifies again, a repair included, "
              "writes one that says history false, so what the Ed25519 key alone signed there no longer counts", file=sys.stderr)
    return status


def _keygen(args: argparse.Namespace) -> int:
    if args.upgrade:
        try:
            wanting, broken = audit.wanting_pair()
            pair = scope.upgrade_key(Path(args.private), Path(args.public), check=_upgrade_check(args, wanting))
        except (OSError, scope.ScopeError, audit.AuditError) as exc:
            print(f"knight scope keygen --upgrade: {t(str(exc))}", file=sys.stderr)
            return 1
        print(f"rewrote {args.private} (keep it private) and {args.public} as a signer pair: your Ed25519 key and a new ML-DSA-65 key")
        print(f"signer pair fingerprint {anchor.fingerprint(pair.public())}, kept Ed25519 key fingerprint "
              f"{anchor.fingerprint(pair.ed25519.public_key())}; the owner installs an anchor that pins the pair before it signs on an anchored host")
        return _upgrade_entries(args, pair, wanting, broken)
    try:
        scope.generate_key(Path(args.private), Path(args.public))
    except FileExistsError:
        # The quickstart walked a second time: the key there may have signed scopes and may be the one the anchor names.
        print(f"refuse: {t(args.private)} is there already, so no new key was made and nothing was changed; go on with that key, or name "
              "another file with --private", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"refuse: cannot write the key pair: {t(str(exc))}", file=sys.stderr)
        return 2
    print(f"wrote {args.private} (keep it private) and {args.public}")
    print(f"signer pair fingerprint {anchor.fingerprint_file(Path(args.public))}; record it, so you can tell this key when the anchor names it")
    return 0


def _anchor_show(args: argparse.Namespace) -> int:
    path = anchor.anchor_path()
    found = anchor.load()
    if found is None:
        print(f"no anchor at {path}")
        return 1
    print(f"anchor {path}: version {anchor.VERSION}, root-owned")
    print(f"  state              {found.state}")
    print(f"  admin              {'true' if found.admin else 'false'}")
    for key in found.operator_keys:
        print(f"  operator key       {key}")
    for a in found.approvers:
        print(f"  approver           {t(a.name)}  credential ID {t(a.credential_id[:12])}  alg {a.alg}  "
              f"{'synced' if a.synced else 'device-bound'}  attestation {t(a.attestation)}  key {a.key_sha256}")
    for root in found.attestation_roots:
        print(f"  attestation root   {root}")
    for name, digest in sorted(found.pins.items()):
        print(f"  pin                {t(name)}  {digest}")
    if found.toolchain.opa is not None:
        print(f"  opa                {found.toolchain.opa}")
    for entry in found.toolchain.site_files:
        print(f"  startup file       {t(entry)}")
    return 0


def _anchor_check(args: argparse.Namespace) -> int:
    path = anchor.anchor_path()
    found = anchor.load()
    if found is None:
        print(f"no anchor at {path}")
        return 1
    # The environment's folder, read without the anchor's refusal, so a difference is reported rather than refused.
    here = paths.named_home()
    if not anchor.same_path(here, found.state):
        print(f"state differs: the anchor at {path} pins {found.state}, and this machine's Knight home is {here}")
        return 1
    print(f"anchor {path} is root-owned, and the state folder it pins is this machine's Knight home, {here}")
    return 0


def _anchor_fingerprint(args: argparse.Namespace) -> int:
    print(anchor.fingerprint_file(Path(args.pub)))
    return 0


def _at_a_terminal() -> bool:
    """Whether a person may be reading: both standard input and standard output are a terminal."""
    return sys.stdin.isatty() and sys.stdout.isatty()


def _key_sha256(public_key: Any) -> str:
    """The SHA-256 of a passkey's public key, the value the anchor pins it by and the one approver add prints."""
    return hashlib.sha256(passkey.unb64url(public_key, "approver public key")).hexdigest()


def _scope_approvers(paths_given: list[Path]) -> list[tuple[anchor.Approver, str, Path]]:
    """Each passkey the scopes list, once, with its model identifier and the scope that names it first.

    The scopes are read and not verified: `knight approver add` on an anchored host leaves a new passkey in an
    unsigned scope, and the owner checks each passkey by its name, credential ID and key hash in the table, against
    what approver add printed. So two passkeys may not share a name, compared ignoring case, in one scope or across
    them: a row with the owner's passkey name and a key of someone else's would read as the owner's.
    """
    found: dict[str, tuple[anchor.Approver, str, Path]] = {}
    for where in paths_given:
        for n, entry in enumerate(passkey.approvers(scope.load(where)), 1):
            if not isinstance(entry, dict):
                raise anchor.AnchorError(f"{where}: approvers entry {n} is not a mapping")
            attestation = entry.get("attestation")
            fields = {
                "credential_id": entry.get("credential_id"),
                "name": entry.get("name"),
                "key_sha256": _key_sha256(entry.get("public_key")),
                "alg": entry.get("alg"),
                "synced": entry.get("synced"),
                "attestation": attestation.get("format") if isinstance(attestation, dict) else None,
            }
            one = anchor.approver(where, n, fields)
            seen = found.get(one.credential_id)
            if seen is not None and seen[0] != one:
                raise anchor.AnchorError(f"credential ID {one.credential_id[:12]} is listed in {seen[2]} and in {where} with different "
                                         "keys or fields; one passkey has one key, so check which scope was changed")
            found.setdefault(one.credential_id, (one, str(entry.get("aaguid") or "unknown"), where))
    named: dict[str, tuple[anchor.Approver, str, Path]] = {}
    for listed in found.values():
        held = named.setdefault(listed[0].name.casefold(), listed)
        if held is not listed:
            raise anchor.AnchorError(f"two passkeys share a name, compared ignoring case: {held[0].name!r} in {held[2]} and "
                                     f"{listed[0].name!r} in {listed[2]}; give each passkey its own name so the table cannot hide "
                                     "one behind another, and check who added the second")
    return list(found.values())


def _held_to_the_installed_anchor(listed: list[tuple[anchor.Approver, str, Path]]) -> None:
    """Refuse a passkey whose credential ID the installed anchor pins with another key.

    A credential ID is public and the scopes are the operator's files, so a key put under the owner's passkey ID
    there would otherwise be pinned by the next install. An anchor that cannot be read is said so on standard error,
    and the init goes on, since printing a replacement is how an unsafe anchor gets fixed.
    """
    try:
        installed = anchor.load()
    except anchor.AnchorError as exc:
        print(f"warning: the installed anchor could not be read ({t(exc)}), so no passkey was compared with the key it pins", file=sys.stderr)
        return
    if installed is None:
        return
    pinned = {a.credential_id: a.key_sha256 for a in installed.approvers}
    for a, _, where in listed:
        held = pinned.get(a.credential_id)
        if held is not None and held != a.key_sha256:
            raise anchor.AnchorError(
                f"the installed anchor pins credential ID {a.credential_id[:12]} with key sha256 {held}, and {where} gives it "
                f"key sha256 {a.key_sha256}; one passkey has one key, so check who changed that scope before installing anything")


def _anchor_init(args: argparse.Namespace) -> int:
    # Prints text only: the owner runs the command it prints, in a terminal of their own. This function and the
    # anchor module start no program (tests/test_anchor.py), and it reads public keys only, never a private key.
    if os.name == "nt":  # pragma: no cover - Windows runs are manual
        raise anchor.AnchorError("Windows cannot show that root owns a file, so Knight installs no anchor there")
    if not args.print_only and not _at_a_terminal():
        raise anchor.AnchorError("knight anchor init prints the install command only to a terminal: run it yourself in a terminal "
                                 "of your own, read the table, then paste the command. --print-only skips this check, for CI")
    keys = [(anchor.fingerprint_file(Path(args.pub)), args.pub)]
    if args.also_key:
        keys.append((anchor.fingerprint_file(Path(args.also_key)), args.also_key))
    listed = _scope_approvers([Path(s) for s in args.scope])
    _held_to_the_installed_anchor(listed)
    # Read without the anchor, so a replacement can be printed while the installed anchor is unsafe or pins another folder.
    state = Path(os.path.abspath(args.state if args.state else paths.named_home()))
    group = args.group or anchor.default_group()
    roots: dict[str, str] = {}
    for where in args.attestation_root:
        for digest in anchor.certificate_hashes(Path(where)):
            roots.setdefault(digest, where)
    found = anchor.Anchor(path=anchor.REAL_PATH, state=state, operator_keys=tuple(k for k, _ in keys),
                          approvers=tuple(a for a, _, _ in listed), attestation_roots=tuple(roots), admin=args.admin)
    text = anchor.render(found)
    command = anchor.install_command(text, group=group)
    mark = "# " if args.print_only else ""
    lines = []
    if args.print_only:
        lines.append("knight anchor init --print-only: printed without the terminal check, for CI; the lines starting with # are the table")
    lines.append(f"What the anchor at {anchor.REAL_PATH} will pin, owned by root:{group}, mode 0644:")
    for fp, source in keys:
        lines.append(f"  operator key       {fp}  from {t(source)}")
    lines.append(f"  state folder       {t(state)}")
    lines.append(f"  admin mode         {'on, admin = true' if args.admin else 'off, admin = false'}")
    for a, model, where in listed:
        lines.append(f"  approver           {t(a.name)}  credential ID {t(a.credential_id)}  model {t(model)}  "
                     f"{'synced' if a.synced else 'device-bound'}  attestation {t(a.attestation)}  from {t(where)}")
        lines.append(f"                     key sha256 {a.key_sha256}")
    if not listed:
        lines.append("  approvers          none; name a scope that lists your passkeys with --scope to pin them")
    for digest, where in roots.items():
        lines.append(f"  attestation root   {digest}  from {t(where)}")
    lines.append("Check the key fingerprint against the one knight scope keygen printed when you made the key, and each passkey's")
    lines.append("name, credential ID and key sha256 against what knight approver add printed when you added it. Then paste the")
    lines.append("command below into your own terminal; sudo asks for your password once.")
    if args.admin:
        lines.append("To turn admin mode off later, run knight anchor init again without --admin and install what it prints.")
    print("\n".join(mark + line for line in lines))
    print()
    print(command, end="")
    return 0


def _steps_shown(job: Any) -> str:
    """`  steps <word>` for each step list a call or a plan candidate carries, and `  pages <word>` for each typed page
    list a disguised crawl carries, in the one ASCII form its argv passes and its hashes bind
    (profile.steps_word, profile.paths_word), and `  <name> <value>` for each of a sign-in walk's three job inputs and for which checks a nuclei call
    runs, or "" for a job with none or one its profile refuses, which never runs. Each is
    bound by hash alone, so it is shown whole before anything is signed."""
    # A workflow's step list is shown as a browse job's is (profile.STEPS_TYPES).
    return _typed_shown(job, (*profile.STEPS_TYPES, "paths", *profile.FLOW_TYPES, profile.NUCLEI_CHECKS))


def _signed_shown(job: Any) -> str:
    """What knight approve shows of a call or a plan candidate before anything is signed, since the signature binds it by
    hash alone: its step lists, then `  <input> <path>` for every path it asks (each object_path input, such as the
    parameter finder's page and the socket of a sign-in upgrade). A two-account read's object is not among them: it stands
    right before the signature, with its marker (_read_lines)."""
    two = isinstance(job, dict) and "owner_account" in job
    return _steps_shown(job) + ("" if two else _typed_shown(job, ("object_path",)))


def _typed_shown(job: Any, types: tuple[str, ...]) -> str:
    """`  <input> <value>` for each input of `types` the job's profile takes, as its hashes bind it, in the inputs' order by name."""
    if not isinstance(job, dict) or not isinstance(job.get("inputs"), dict):
        return ""
    try:
        prof = profile.load(str(job.get("lane")), str(job.get("tool")), catalog_profile=job.get("profile") or None)
        values = prof.values(job["inputs"])
    except (profile.ProfileError, TypeError, ValueError):
        return ""
    return "".join(f"  {name} {values[name]}" for name, spec in sorted(prof.data["inputs"].items()) if spec["type"] in types)


def _accounts_shown(job: dict[str, Any]) -> str:
    """The test accounts a call or a batch item binds, worded as approval.summary words them, or "" for none."""
    return (f" as account {job['account']}" if "account" in job else "") + (f", reading what account {job['owner_account']} owns" if "owner_account" in job else "")


def _signer(args: argparse.Namespace):
    # Imported here: only commands that sign reach an authenticator.
    from knight import authenticator

    return authenticator.signer(args.authenticator)


def _input_add(args: argparse.Namespace) -> int:
    """knight input add: keep a file as an input member, owner-only, under the Knight home at inputs/<its SHA-256>, the
    one place the harness opens a sha256 input's member (run.check_input_members), and print its hash and its size.

    The file may be one an outsider wrote, such as an API definition, so nothing here parses it and nothing of it is
    printed. It is opened without following a link, its type and size are read from the open descriptor, and at most
    profile.MAX_INPUT_BYTES plus one bytes are read: a link, a folder, a pipe, a file over that cap or one that grows
    past it while it is read is refused, and nothing is kept. Each profile's own max_bytes is checked when a call runs.
    """
    source = Path(args.file)
    cap = profile.MAX_INPUT_BYTES
    try:
        # Nonblocking, so a pipe in the file's place is refused below instead of hanging the open.
        fd = os.open(source, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError as exc:
        why = "is not a regular file" if exc.errno == errno.ELOOP else f"cannot be read: {exc.strerror}"
        print(f"knight input add: {source} {why}; nothing was kept", file=sys.stderr)
        return 1
    handle = None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            print(f"knight input add: {source} is not a regular file; nothing was kept", file=sys.stderr)
            return 1
        if info.st_size > cap:
            print(f"knight input add: {source} is {info.st_size} bytes, larger than the {cap} byte cap; nothing was kept", file=sys.stderr)
            return 1
        handle = os.fdopen(fd, "rb")
    finally:
        # Until the file object owns the descriptor, every way out closes it here.
        if handle is None:
            os.close(fd)
    with handle:
        data = handle.read(cap + 1)
    if len(data) > cap:
        print(f"knight input add: {source} grew past the {cap} byte cap while it was read; nothing was kept", file=sys.stderr)
        return 1
    digest = hashlib.sha256(data).hexdigest()
    paths.replace_private(paths.private_dir(paths.home() / "inputs") / digest, data)
    print(f"sha256 {digest}")
    print(f"bytes {len(data)}")
    return 0


def _artifact_add(args: argparse.Namespace) -> int:
    """knight artifact add: seal a file the signed scope lists by its SHA-256 into its engagement's evidence store and
    record it (artifacts.add). Prints the hash, the size and the chain entry, and nothing of the file."""
    added = artifacts.add(Path(args.file), scope.verify(Path(args.scope), Path(args.pub)))
    print(f"sha256 {added.sha256}")
    print(f"bytes {added.size}")
    if added.found:
        print("a sealed file of this name was already there and was not looked at; a reader refuses one that does not open to this hash")
    print(f"audit chain entry {added.entry['seq']}{', written when it was first added' if added.already else ''}")
    return 0


def _sign_checked(path: Path, key: Path, signer: Callable[[], Any], change_approvers: bool,
                  before: Callable[[dict[str, Any]], None] | None = None) -> Path:
    """Sign the scope at `path` as one read of it found it, and write the signatures beside it only while it still holds that.

    The file is read once into a copy in an owner-only temporary folder, and every step runs on the copy, which no
    other process can swap: the canonical bytes, which refuse a value that is not plain JSON with verify's words; the
    schema check, so the command never signs what verify would refuse, such as a file made of exactly a callback
    statement's seven keys, which the same key signs with no domain prefix (docs/engineering/known-gaps.md); every check scope.sign makes of what the
    scope says (scope.sign_problem), that osint.may_hear names each row as it stands among them, all of which scope.sign repeats; `before`, which may print the summary
    or refuse; and scope.sign, which reads the copy again and is called as it is for any file. `signer` is
    asked for the passkey signer only then. After sign returns, the file at `path` is read again: its canonical bytes
    must be the ones checked, and the signature sign wrote must verify over them, both halves, with the public pair of `key`. Only
    then are the copy's signature, and its passkey signature or the lack of one, written beside `path`, so a file
    swapped at any point never gets a signature beside it, and a pin sign wrote for the copy goes back to what it was.
    """
    from knight.schema import check_scope

    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise scope.ScopeError(f"cannot read scope {path}: {exc}") from exc
    held = Path(tempfile.mkdtemp(prefix="knight-sign-"))
    try:
        copy = held / path.name
        copy.write_bytes(raw)
        try:
            doc = scope.load(copy)
            checked = scope.canonical_bytes(doc)
            problems = check_scope({"scope": scope.unverified(doc)})
            if problems:
                listed = "; ".join(problems[:5]) + (f"; and {len(problems) - 5} more" if len(problems) > 5 else "")
                raise scope.ScopeError(f"{copy} does not match the scope schema: {listed}")
            duplicate = scope.sign_problem(doc)
            if duplicate is not None:
                raise scope.ScopeError(f"{copy}: {duplicate}")
            if before is not None:
                before(doc)
            engagement = str(doc.get("engagement"))
            try:
                pin = passkey.pinned(engagement)
            except passkey.PasskeyError:
                pin = None  # scope.sign refuses an unreadable pin with its own message
            scope.sign(copy, key, signer(), change_approvers=change_approvers)
        except scope.ScopeError as exc:
            # The words name the file the person gave, never the copy.
            raise scope.ScopeError(str(exc).replace(str(copy), str(path))) from exc
        from knight import signer as signing

        try:
            same = scope.canonical_bytes(scope.load(path)) == checked
            signature = scope.signature_path(copy).read_bytes()
            # Both halves of the pair's document, against the public half of the pair in `key`.
            signing.verify("scope", checked, signing.parse_document(signature), scope.private_pair(key).public())
        except (scope.ScopeError, OSError, signing.SignerError):
            same = False
        if not same:
            if passkey.pinned(engagement) != pin:
                # The pin sign wrote names bytes no file holds now, so it goes back to what it was, a change the chain records.
                passkey.write_pin(engagement, pin["approvers"] if pin is not None else [], pin["scope_sha256"] if pin is not None else "")
            raise scope.ScopeError(f"{path} changed while it was signed, so what was signed is not the file there now; "
                                   "no signature was written beside it, check the file and sign it again")
        out = scope.signature_path(path)
        out.write_bytes(signature)
        made, extra = scope.passkey_path(copy), scope.passkey_path(path)
        if made.exists():
            extra.write_bytes(made.read_bytes())
        else:
            extra.unlink(missing_ok=True)
        return out
    finally:
        shutil.rmtree(held, ignore_errors=True)


def _sign(args: argparse.Namespace) -> int:
    # With no passkey listed or pinned, no authenticator shows the summary, so it is printed here first, with a line
    # for each address target. It asks nothing; _sign_checked signs the bytes it was printed from.
    path = Path(args.scope)

    def show(doc: dict[str, Any]) -> None:
        try:
            alone = not passkey.approvers(doc) and passkey.pinned(str(doc.get("engagement"))) is None
        except passkey.PasskeyError:
            return  # scope.sign refuses an unreadable pin with its own message
        if not alone:
            return
        try:
            lines = [scope.summary(doc), *scope.target_lines(doc)]
        except (TypeError, AttributeError, ValueError):
            # A field the summary cannot read shows nothing. The schema check before this refuses every malformed
            # field known, such as targets that are not a list, so this guards a field the schema lets through later.
            return
        print("\n".join(t(line) for line in lines))

    out = _sign_checked(path, Path(args.key), lambda: _signer(args), args.change_approvers, show)
    extra = scope.passkey_path(path)
    print(f"signed {args.scope}; signature in {out}" + (f", passkey signature in {extra}" if extra.exists() else ""))
    return 0


PASSKEY_INTRO = """A passkey adds a second signature to this engagement's scope, approvals and plan batches.
With approval_signers left at its default, a copied key file alone can no longer sign for the engagement.
It changes what signs, and how often Knight asks stays your choice.
Nothing about you leaves this machine. Knight keeps the passkey's public key, credential ID, model identifier
and attestation result in this scope file, and its pin, counter and audit records under $KNIGHT_HOME.
Your fingerprint or face stays on your device. A security key PIN, when asked, is typed here and passed
straight to the key; Knight never stores or logs it."""


def _typed_yes(question: str) -> bool:
    """Whether the person at the terminal typed the whole word yes."""
    try:
        return input(f"{t(question)} Type yes to allow it: ").strip().lower() == "yes"
    except EOFError:
        return False


def _confirm(question: str) -> bool:
    try:
        return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def _approver_add(args: argparse.Namespace) -> int:
    from knight import authenticator

    path = Path(args.scope)
    doc = scope.load(path)
    current = passkey.settings()
    if current.anchored and args.yes:
        # On a host with an anchor this passkey is about to be pinned by root, so the person checks it before anything.
        raise passkey.PasskeyError("--yes is refused on a host with an anchor: check the new passkey's ID yourself before it is pinned")
    device_bound = args.device_bound or current.device_bound
    attestation = doc.get("require_attestation") is True
    print(PASSKEY_INTRO)
    challenge = secrets.token_bytes(32)
    raw = authenticator.register(args.authenticator, args.name, challenge, device_bound, attestation)
    entry = passkey.verify_registration(raw, challenge, args.name)
    # Whoever answered the page first created this passkey, so the person checks it is theirs before it is pinned.
    print(
        f"new passkey: model {entry.get('aaguid')}, {'synced' if entry['synced'] else 'device-bound'}, "
        f"attestation {t(entry['attestation']['format'])}, credential ID {entry['credential_id'][:12]}, "
        f"key sha256 {_key_sha256(entry['public_key'])}; record the key sha256, so you can tell this passkey when the anchor names it"
    )
    if entry["synced"] and device_bound:
        why = "you asked for --device-bound" if args.device_bound else f"{current.mode} mode takes device-bound passkeys only"
        raise passkey.PasskeyError(f"that passkey can sync to other devices and {why}; use a security key or Windows Hello")
    if attestation and not entry["attestation"]["chain_verified"]:
        raise passkey.PasskeyError("the scope requires attestation and this authenticator's does not chain to a root in $KNIGHT_HOME/attestation-roots")
    if not args.yes and not _confirm(
        f"If you used the browser, its page shows the new passkey's ID: does it start with {entry['credential_id'][:12]}? "
        "If the page said Knight did not take the answer, or the ID differs, say no."
    ):
        print("nothing was added; the scope is unchanged")
        return 1
    rewrites = doc.get("approvers") is not None
    old = scope.add_approver(path, entry)
    if rewrites and "#" in old:
        print(f"note: {path} was written out again to add the approver, so its comments were dropped; the old text is not kept")
    record = {
        "name": entry["name"], "credential_id": entry["credential_id"], "synced": entry["synced"],
        "aaguid": entry.get("aaguid"), "attestation": entry["attestation"]["format"], "settings": current.summary(),
    }
    if current.anchored:
        # The chain records the enrollment here, since the scope sign that follows the install records none, and
        # names the key the anchor will have to pin.
        audit.append(str(doc.get("engagement")), "approver_added", {**record, "pending_anchor": True, "key_sha256": _key_sha256(entry["public_key"])})
        # The anchor lists the approvers, so a scope naming one it does not list cannot be signed yet: root pins it first.
        # The sign that follows needs the key, and --change-approvers only when this engagement's approvers are pinned.
        change = " --change-approvers" if passkey.pinned(str(doc.get("engagement"))) is not None else ""
        print(
            f"added passkey {t(args.name)} to {path}; the scope is not signed again yet, because on a host with an anchor "
            f"only the approvers the anchor lists approve. Next: run {_reinit_hint(path)}, install what it prints, then run "
            f"knight scope sign {path} --key {args.key}{change}"
        )
        return 0
    def lists_it(signed: dict[str, Any]) -> None:
        # The file read to sign must be the one add_approver wrote, so the passkey just added is asked to sign it.
        if not any(isinstance(a, dict) and a.get("credential_id") == entry["credential_id"] for a in passkey.approvers(signed)):
            raise scope.ScopeError(f"{path} does not list the passkey {t(args.name)} that was just added, so it changed "
                                   "after the passkey was added; check the file and add the passkey again")

    try:
        # Signed as knight scope sign signs, from one read of the file (_sign_checked).
        _sign_checked(path, Path(args.key), lambda: authenticator.signer(args.authenticator), True, lists_it)
    except BaseException:
        # Nothing half done, even on Ctrl-C: the file goes back to what it was, and the old signature still matches it.
        path.write_text(old, encoding="utf-8")
        raise
    audit.append(str(doc.get("engagement")), "approver_added", record)
    kind = "synced" if entry["synced"] else "device-bound"
    print(f"added {kind} passkey {t(args.name)} to {path} and signed the scope with both signatures; approvals for {t(str(doc.get('engagement')))} now need it")
    return 0


def _reinit_hint(path: Path) -> str:
    """The anchor init command that keeps what the installed anchor pins and adds the scope `path`.

    Init writes only what it is given, so each flag the installed anchor needs is named, and the scopes and roots it
    pins now are asked for again. The state folder is named as the anchor pins it, since init would otherwise pin
    this machine's default Knight home.
    """
    found = anchor.load()
    words = ["knight anchor init --pub <your public key>"]
    if found is not None:
        words.append(f"--state {shlex.quote(str(found.state))}")
    if found is not None and len(found.operator_keys) > 1:
        words.append("--also-key <your second public key>")
    words.append(f"--scope {path}")
    if found is not None and found.approvers:
        words.append("--scope <every scope that lists a passkey the anchor pins now>")
    if found is not None and found.attestation_roots:
        words.append("--attestation-root <every root file the anchor pins now>")
    if found is not None and found.admin:
        words.append("--admin")
    return " ".join(words)


def _approver_list(args: argparse.Namespace) -> int:
    doc = scope.load(Path(args.scope))
    pin = passkey.pinned(str(doc.get("engagement")))
    listed = passkey.approvers(doc)
    print(f"mode {passkey.settings().mode}; approval signers {', '.join(sorted(passkey.approval_signers(doc)))}; {'pinned' if pin is not None else 'not pinned yet'}")
    for a in listed:
        try:
            key = _key_sha256(a.get("public_key"))
        except passkey.PasskeyError:
            key = "unreadable"
        print(f"  {t(str(a.get('name')))}  {'synced' if a.get('synced') else 'device-bound'}  alg {a.get('alg')}  {t(str(a.get('credential_id')))[:16]}  key sha256 {key}")
    if not listed:
        print("  no passkey approvers; the key file alone signs (knight approver add sets one up)")
    return 0


def _verify(args: argparse.Namespace) -> int:
    verified = scope.verify(Path(args.scope), Path(args.pub))
    print(f"signature on {args.scope} is valid")
    for line in scope.outranked(verified):
        print(t(line))
    return 0


def _ranks(text: str) -> list[int]:
    try:
        ranks = [int(r) for r in text.split(",")]
    except ValueError as exc:
        raise batch.BatchError(f"--ranks takes whole numbers separated by commas, not {text!r}") from exc
    if any(r < 1 for r in ranks):
        raise batch.BatchError("ranks start at 1")
    return ranks


def _logins_shown(doc: dict[str, Any], verified: dict[str, Any], ranks: list[int]) -> list[str]:
    """One line for each test account the chosen ranks sign in over SSH as, with its login name from the signed scope: a
    plan names the account by id alone."""
    lines = []
    for c in doc.get("candidates") or []:
        login = accounts.ssh_user(verified, c.get("account")) if isinstance(c, dict) and c.get("rank") in ranks else None
        if login is not None:
            lines.append(f"account {t(str(c['account']))} signs in to {t(str(c.get('target')))} over SSH as {t(login)}")
    return list(dict.fromkeys(lines))


def _bound_shown(doc: dict[str, Any], ranks: list[int]) -> list[str]:
    """One line for the Atomic test, and for the Caldera operation, that each chosen rank names: both are bound by the
    argument hash alone, so a person is shown them before the signature."""
    lines = []
    for c in doc.get("candidates") or []:
        if isinstance(c, dict) and c.get("rank") in ranks:
            for word, value in (("test", approval.atomic_test(c)), ("operation", approval.caldera_operation(c))):
                if value is not None:
                    lines.append(f"rank {c['rank']}: {word} {t(value)}")
    return lines


def _resent(dry: run.Result) -> str | None:
    """What a signed send or race puts on the wire, in words, from the command line its dry run built: the method, the URL's
    path, how many copies, the body's length, type and hash, and whether the staging mark is asked for. None for any other call. The call names its finding by id and its
    body by hash alone, which tell the signer neither that a record is deleted nor how often."""
    if (dry.call.get("tool"), dry.call.get("profile")) not in (("replay", "send"), ("replay", "race")):
        return None
    given = {flag: value for flag, value in zip(dry.argv, dry.argv[1:], strict=False) if flag.startswith("--")}
    body = base64.b64decode(given["--body-b64"].removeprefix(findings.REPLAY_BODY_PREFIX))
    copies = int(given["--sends"])
    held = f"a body of {len(body)} bytes as {given['--content-type']}, SHA-256 {given['--body-sha256'][:12]}" if body else "no body"
    staging = (dry.call.get("replay_of") or {}).get("api_methods") == "destructive"
    return (f"sends {given['--method']} {given['--scheme']}://{given['--host-header']}{given['--path']} "
            f"{'once' if copies == 1 else f'{copies} times at once'}, with {held}"
            + ("; a destructive API scan found it, so it runs only on a target the scope marks staging" if staging else ""))


def _bound_named(signed: dict[str, Any]) -> None:
    """Prints who and what a signature just made is bound to beside its target: accounts, and a cloud call's subject."""
    # The test account the call signs in as is bound in the signature just made, so it is named here too.
    if "account" in signed:
        print(f"  account {t(str(signed['account']))}")
    # A two-account read's owner is bound the same way, so it is named on its own line after the account.
    if "owner_account" in signed:
        print(f"  owner account {t(str(signed['owner_account']))}")
    # A cloud-audit call's subject and account are bound too, and its host is the same for every subject.
    if "subject" in signed:
        print(f"  subject {t(str(signed['subject']))}")
    if "cloud_account" in signed:
        print(f"  cloud account {t(str(signed['cloud_account']))}")


def _refuse_unnamed_file(call: dict) -> None:
    """Stop knight approve on a call that reads a file no approval can name (approval.BOUND), before anything is signed."""
    if call.get("lane") == profile.ARTIFACT_LANE:
        # An approval names no artifact (approval.BOUND), so a signature on such a call would not say which file it is for.
        raise approval.ApprovalError("the call reads an artifact, and an approval names none, so nothing was signed; a call that only reads an artifact needs no signature")
    if call.get("lane") == profile.CLUSTER_LANE:
        # Nor does it name a recorded cluster file, and the gate opens no call on one by a signature.
        raise approval.ApprovalError("the call reads a recorded cluster file, and an approval names none, so nothing was signed; the signed scope alone opens such a call")


def _said_of(call: dict[str, Any]) -> list[str]:
    """What a signer reads of a call beside its hashes: what a seeded read writes, and that a browser job keeps no request rate, whatever
    the scope signs."""
    return [words for words in (profile.seed_words(call), scope.unpaced_words(call)) if words]


def _refuse_unsignable(call: dict[str, Any]) -> None:
    """Refuse, as approval.ApprovalError, a call no approval of its own can be signed for: one that reads a file the
    approval would not name (_refuse_unnamed_file), and a confirm of a plan, since one approval holds no plan
    (run.CONFIRM_BY_BATCH)."""
    _refuse_unnamed_file(call)
    if call.get("tool") == profile.CONFIRM_TOOL and call.get("plan_sha256") is not None:
        raise approval.ApprovalError(run.CONFIRM_BY_BATCH)


def _approve(args: argparse.Namespace) -> int:
    if bool(args.call) == bool(args.plan):
        raise approval.ApprovalError("give --call for one call or --plan for a batch over a recorded plan")
    if args.plan:
        if not args.pub or not args.run_id:
            raise batch.BatchError("--plan needs --pub and --run-id")
        # The signed scope as is: the plan was made from it, and batch.sign checks the halt itself.
        verified = scope.verify(Path(args.scope), Path(args.pub))
        doc = _read_plan(args.plan)
        if args.no_passkey and passkey.PAIR not in passkey.approval_signers(verified):
            raise batch.BatchError("this scope does not accept the key file alone; drop --no-passkey")
        signer = None if args.no_passkey else _signer(args)

        bound: dict[int, tuple[dict[str, Any], list[str]]] = {}

        def show(ranks: list[int]) -> None:
            # What the batch would cost, shown once the plan checks out and before anything is signed (decision 0017).
            try:
                shown = estimate.lines(estimate.summarize(doc, ranks=ranks))
            except Exception as exc:  # noqa: BLE001 - the estimate informs the signature and never stops one the checks allowed
                # A catalog edited by hand can hold any shape; the batch checks already passed.
                shown = [f"estimate unavailable: {exc}"]
            for line in shown:
                print(t(line))
            for line in (*_logins_shown(doc, verified, ranks), *_bound_shown(doc, ranks)):
                print(f"  {line}")
            # A step list and each path a call asks are shown whole before anything is signed: hashes alone tell a person nothing.
            for c in doc.get("candidates") or []:
                if isinstance(c, dict) and c.get("rank") in ranks:
                    if _signed_shown(c):
                        print(f"  rank {c['rank']}:{t(_signed_shown(c))}")
                    for words in _said_of(c):
                        print(f"  rank {c['rank']}: this call {t(words)}")
            # So is each command line, with the accounts it uses: the batch binds it by its hash.
            planned = {c.get("rank"): c for c in doc.get("candidates") or [] if isinstance(c, dict)}
            for rank, (item, lines) in bound.items():
                print(f"rank {rank} {t(item['tool'])} on {t(item['target'])}{t(_accounts_shown(item))}:")
                for line in lines:
                    print(f"  {t(line)}")
                for line in _read_lines(planned.get(rank), "  "):
                    print(line)

        signed = batch.sign(doc, verified, Path(args.pub), Path(args.key), args.run_id, _ranks(args.ranks) if args.ranks else None, args.ttl, signer, before_signing=show,
                            on_item=lambda item, lines: bound.__setitem__(item["rank"], (item, lines)))
        out = Path(args.out)
        out.write_text(json.dumps(signed, indent=2) + "\n", encoding="utf-8")
        ranks = ", ".join(str(i["rank"]) for i in signed["items"])
        # Name every job the one signature covers, so nothing is approved unseen.
        planned = {c.get("rank"): c for c in doc.get("candidates") or [] if isinstance(c, dict)}
        for i in signed["items"]:
            ports = ((planned.get(i["rank"]) or {}).get("inputs") or {}).get("ports")
            named = f"  ports {','.join(str(p) for p in ports)}" if isinstance(ports, list) and ports else ""
            # The test account an item signs in as is bound in the signature too, so it is named on the item's line.
            named += f"  account {i['account']}" if "account" in i else ""
            # A two-account read's owner is bound the same way, so it follows, worded as batch.summary words it.
            named += f", reading what account {i['owner_account']} owns" if "owner_account" in i else ""
            # An emulate item's Atomic test is bound the same way, so it follows, worded as batch.summary words it.
            named += f", test {i['test']}" if "test" in i else ""
            named += f"  subject {i['subject']}" if "subject" in i else ""
            named += f"  cloud account {i['cloud_account']}" if "cloud_account" in i else ""
            named += _steps_shown(planned.get(i["rank"]))
            print(f"  rank {i['rank']}: {t(i['lane'])}/{t(i['tool'])}{'/' + t(i['profile']) if i.get('profile') else ''} on {t(i['target'])}  args {i['args_sha256'][:12]}  exec {i['exec_sha256'][:12]}{t(named)}")
        print(f"approved plan {signed['plan_sha256'][:12]} (record {signed['plan_entry']}) ranks {ranks} for run {t(args.run_id)} until {signed['expires']}; wrote {out}")
        return 0
    if args.ranks or args.run_id:
        raise approval.ApprovalError("--ranks and --run-id go with --plan")
    doc = scope.load(Path(args.scope))
    operator = doc.get("operator")
    if not isinstance(operator, str) or not operator:
        raise scope.ScopeError(f"{args.scope} names no operator")
    if args.no_passkey and passkey.PAIR not in passkey.approval_signers(doc):
        raise approval.ApprovalError("this scope does not accept the key file alone; drop --no-passkey")
    # On a host with an anchor and admin mode off, every approval needs a passkey (OQ7 (a)): refuse before anything is
    # signed, as batch.sign does for a plan batch, so no approval the gate would refuse is written.
    if passkey.approvals_need_passkey(passkey.settings()):
        if not passkey.approvers(doc):
            raise approval.ApprovalError("the scope lists no passkey approver, and on a host with an anchor every approval needs a passkey signature; add one with knight approver add")
        if args.no_passkey:
            raise approval.ApprovalError("on a host with an anchor every approval needs a passkey signature, so this approval needs one; drop --no-passkey")
    # A cloud-audit call is signed as knight run will run it: the host and the account its subject's row names, which the
    # approval binds (run.cloud_target), so the documented call with no target is signed too.
    call = run.cloud_target(approval.load_json(Path(args.call), "call"), doc)
    _refuse_unsignable(call)
    # A subject the scope does not list once can only be refused, so no touch is spent on it.
    if call.get("lane") == "cloud-audit" and call.get("target") == run.CLOUD_UNLISTED:
        raise approval.ApprovalError("the call's cloud subject is not one the scope lists once in cloud_subjects, so it can only be refused; nothing was signed")
    # The exec hash is the harness's: a dry run sets it the way knight run will, as batch.sign does for a plan. A dry
    # run returns before the gate and reads no key, so the scope as loaded serves. A value in the file must be the same.
    # Signing runs nothing, so a retest's call file, which knight verify --retest --emit-calls wrote for a verified or
    # fixed finding, is signed too (findings.REPLAYED); the call itself runs only under knight verify --retest, since
    # every other command replays a candidate alone, and a send or race takes a candidate alone here as well.
    dry = run.execute(dict(call), doc, Path(args.pub or ""), dry_run=True, statuses=findings.REPLAYED)
    if dry.status != "dry_run":
        raise approval.ApprovalError(f"the call does not run: {'; '.join(dry.reasons)}")
    if "exec_sha256" in call and call["exec_sha256"] != dry.call["exec_sha256"]:
        raise approval.ApprovalError(f"call exec_sha256 {call['exec_sha256']!r} does not match the harness's {dry.call['exec_sha256']!r} for this call")
    call["exec_sha256"] = dry.call["exec_sha256"]
    # A step list and each path the call asks are shown whole before anything is signed: the approval binds them by hash alone.
    shown = _signed_shown(call)
    if shown:
        print(f"{t(call['tool'])} on {t(call['target'])}:{t(shown)}")
    # So is what _said_of says of it, on every route that signs, the key file alone among them.
    for words in _said_of(call):
        print(f"{t(call['tool'])}/{t(call['profile'])} on {t(call['target'])}: this call {t(words)}")
    # The whole command line, before anything is signed, with the accounts and the seeds: the approval binds each by hash or by
    # id, and a hash tells a person nothing.
    family, members = run.call_family(dry.call)[0], [*approval.member_lines(call), *run.sensor_lines(call, doc), *run.confirm_lines(call, dry.argv, doc)]
    print(f"{t(call['tool'])} on {t(call['target'])}{t(_accounts_shown(call))}:")
    for line in approval.command(dry.argv, family, members):
        print(f"  {t(line)}")
    for line in _read_lines(call, "  "):
        print(line)
    seeds = (call.get("inputs") or {}).get("seeds") if isinstance(call.get("inputs"), dict) else None
    for seed in sorted(seeds) if isinstance(seeds, list) else []:
        print(f"  seed {t(str(seed))}")
    # The login name an emulate call's test runs as, from the scope and shown before the signature: the call names its
    # account by id alone.
    login = accounts.ssh_user(doc, call.get("account"))
    if login is not None:
        print(f"{t(call['tool'])} on {t(call['target'])}: account {t(str(call['account']))} signs in over SSH as {t(login)}")
    # And so is the request a send or a race puts on the wire, which the call names by its finding's id and a hash.
    if resent := _resent(dry):
        print(f"{t(call['tool'])}/{t(call['profile'])} on {t(call['target'])}: this call {t(resent)}")
    listed = None if args.no_passkey else passkey.approvers(doc)
    # An emulate call's Atomic test and an import's Caldera operation are in the argument hash alone, so each is shown before
    # anything is signed: a key file asks for no touch, and a passkey signer reads it again on the line they touch for
    # (approval.summary).
    test = approval.atomic_test(call)
    if test is not None:
        print(f"  test {t(test)}")
    operation = approval.caldera_operation(call)
    if operation is not None:
        print(f"  operation {t(operation)}")
    # What the call will ask of its target, last before the signature, as a plan's signer is shown it (show, above): a
    # cloud read is in no plan, and one may ask hundreds of times.
    try:
        asked = estimate.call_lines(call, doc.get("limits"))
    except Exception as exc:  # noqa: BLE001 - the estimate informs the signature and never stops one the checks allowed
        asked = [f"estimate unavailable: {exc}"]
    for line in asked:
        print(f"  {t(line)}")
    signed = approval.sign(call, operator, Path(args.key), args.ttl, listed, _signer(args) if listed else None, argv=dry.argv, family=family, members=members,
                           sensor=run.capture_sensor(call, doc))
    out = Path(args.out)
    out.write_text(json.dumps(signed, indent=2) + "\n", encoding="utf-8")
    print(f"approved {t(call['tool'])} on {t(call['target'])} for run {t(call['run_id'])} until {signed['expires']}; wrote {out}")
    _bound_named(signed)
    return 0


def _read_lines(job: Any, indent: str) -> list[str]:
    """What a two-account read or a signed-in flow reads (_swap_lines; _flow_lines), for a call or a plan's candidate:
    printed before the signature that lets it read, and never again after."""
    if not isinstance(job, dict):
        return []
    return [*_swap_lines(job.get("inputs"), "owner_account" in job, indent), *_flow_lines(job, indent)]


def _swap_lines(inputs: Any, swap: bool, indent: str) -> list[str]:
    """knight approve's lines for a two-account read (a call naming an owner_account): its object, then its marker, each
    on its own line as the terminal shows text, and the same for each object of a list; none for any other call."""
    if not swap or not isinstance(inputs, dict):
        return []
    reads = accountsource.single_reads(inputs) if accountsource.LIST_INPUT in inputs else [inputs]
    return [f"{indent}{word} {t(str(one.get(word)))}" for one in reads for word in ("object", "marker")]


def _flow_lines(job: Any, indent: str) -> list[str]:
    """knight approve's lines for a signed-in flow, beside its step list (_steps_shown): the step a variant
    call leaves out in its second run, by number, type and name or path, and the marker its last page is read for; none
    for any other call."""
    inputs = job.get("inputs") if isinstance(job, dict) else None
    if not isinstance(inputs, dict) or (job.get("lane"), job.get("tool"), job.get("profile")) not in [(r.lane, r.tool, r.profile) for r in accounts.WORKFLOW_ROWS]:
        return []
    lines = []
    steps, skip = inputs.get("steps"), inputs.get("skip")
    if isinstance(steps, list) and type(skip) is int and 0 < skip <= len(steps) and isinstance(steps[skip - 1], dict):
        step = steps[skip - 1]
        lines.append(f"{indent}runs the steps twice, the second time without step {skip}: {t(str(step.get('type')))} {t(str(step.get('name', step.get('path', ''))))}".rstrip())
    return [*lines, f"{indent}marker {t(str(inputs.get('marker')))}"]


def _check(args: argparse.Namespace) -> int:
    verified = audit.apply_halt(scope.verify(Path(args.scope), Path(args.pub)))
    # A cloud-audit call is judged at the host the scope lists for its subject, as knight run judges it (run.cloud_target).
    call = run.cloud_target(approval.load_json(Path(args.call), "call"), verified)
    # An approval only reaches the gate through --approval, after its signature
    # checks out. Anything under `approval` in the call file is discarded, and
    # so is `planned`, which only `knight run` sets for a claimed plan call.
    call.pop("approval", None)
    call.pop("planned", None)
    call.pop("actor_step", None)
    # The egress port is the harness's to read from the profile, as `knight run` does.
    call.pop("egress_port", None)
    # The catalog is read once before the profile's port and the hash read it, so a call the hash never reads (an osint
    # lookup, inputs that are not a mapping) is refused under a refused catalog too, as knight run refuses it.
    try:
        tools.catalog()
    except run.CATALOG_UNREAD as exc:
        return _catalog_refused(f"cannot read the catalog: {exc}")
    call |= profile.egress_fields(call.get("lane"), call.get("tool"), call.get("profile"), call.get("inputs"), service=call.get("service"))
    # exec_sha256 and the other fields only the harness may set (run.EXEC_FIELDS) are dropped too, and the hash comes
    # from the same binding call knight run makes.
    for key in run.EXEC_FIELDS:
        call.pop(key, None)
    # So is what the call says its subject is, but for a lookup's, and the class and the network the gate judges come from the
    # call's own profile, as knight run hands them over.
    if call.get("lane") != "osint":
        call.pop("subject_kind", None)
    for key in profile.dropped_fields(call.get("lane")):
        call.pop(key, None)
    call |= profile.subject_fields(call.get("lane")) | profile.gate_fields(call)
    try:
        call |= _exec_fields(call)
    except binding.BindingError as exc:
        # The hash's catalog read refused a catalog the read above found sound, as the same refusal.
        return _catalog_refused(str(exc))
    # The model endpoint is the signed scope's to name, as knight run names it.
    call.pop("ai_endpoint", None)
    endpoint = profile.ai_endpoint(call, verified)
    if endpoint is not None:
        call["ai_endpoint"] = endpoint
    # So are the MCP server and the Caldera server, from the call's target and the egress_port read above, and a module
    # check's family, from the reviewed allowlist, as knight run names them.
    call.pop("mcp_server", None)
    call.pop("caldera_server", None)
    call.pop("module_family", None)
    call |= profile.scope_servers(call, verified)
    # So is the API definition a web API scan reads, as knight run names it.
    for key in profile.API_FIELDS:
        call.pop(key, None)
    call |= profile.api_fields(call, verified)
    # The daemon is the harness's to name as well, so a caller's own value is dropped here.
    call.pop("daemon", None)
    # So is the work a replay resends (replay_of): knight run takes it from the finding the audit chain vouches for
    # (run.replay_request), and so does a dry run of the call here, which refuses as knight run would when it does not build.
    call.pop("replay_of", None)
    if _replays(call):
        dry = run.execute(dict(call), verified, Path(args.pub), dry_run=True)
        if dry.status != "dry_run":
            print("refuse")
            for reason in dry.reasons:
                print(f"  - {t(reason)}")
            return 2
        call["replay_of"] = dry.call["replay_of"]
    if args.approval:
        signed = approval.load_json(Path(args.approval), "approval")
        call["approval"] = approval.verify(signed, call, verified.get("operator"), Path(args.pub), verified)
        # The chain decides, as in the run loop, and the ledger is a second witness; a chain that does not verify refuses.
        engagement = call["approval"].get("engagement")
        if not isinstance(engagement, str):
            raise approval.ApprovalError(f"approval nonce {signed['nonce']} names no engagement, so the audit chain cannot say whether it was spent")
        try:
            spent = approval.spent_at(audit.entries(engagement), signed["nonce"])
        except (audit.AuditError, UnicodeDecodeError) as exc:
            raise approval.ApprovalError(f"the audit chain does not verify, so approval nonce {signed['nonce']} cannot be checked: {exc}") from exc
        if spent is not None:
            raise approval.ApprovalError(run.already_spent(signed["nonce"], spent))
        ledger = approval.Ledger(Path(args.ledger) if args.ledger else approval.default_ledger())
        try:
            if ledger.is_spent(signed["nonce"]):
                raise approval.ApprovalError(f"approval nonce {signed['nonce']} was already used")
        finally:
            ledger.close()
    # The owner's proof for the target, checked now, as the run loop would.
    prover = authorize.Prover(Path(args.scope), public_key=Path(args.pub))
    # A cloud-audit call's host is the provider's, and the gate asks no owner's proof of it, so none is looked for.
    if call.get("lane") == osint.LANE and isinstance(call.get("service"), str) and isinstance(call.get("subject"), str):
        # A program's lookup is judged by its own subject's proof, in the subject's one spelling, as osint.execute judges it.
        kind = str(call.get("subject_kind"))
        if osint.recordable(verified, kind, call["subject"]):
            call["subject"] = osint.canonical_subject(kind, call["subject"])
        verified = prover.attach_subject(verified, kind, call["subject"])
    else:
        verified = prover.attach(verified, call.get("target"), call.get("artifact")) if call.get("lane") != "cloud-audit" else prover.attach_cloud(verified)
    if isinstance(call.get("resolved_address"), str) and call.get("lane") != "cloud-audit":
        verified = prover.attach_address(verified, call["resolved_address"], call.get("target"))
    # The daemon the signed scope plans for the call's lane and class, as the run loop's first ask names it; an open source intelligence (OSINT) ask names none.
    if call.get("lane") != "osint":
        call |= {**daemons.capture_fields(call), "daemon": daemons.planned_daemon(call, verified, profile.planned_class(call.get("tool"), call.get("profile")))}
    # An emulate call knight run would refuse from the signed scope and the allowlist alone is refused here in the same
    # words, so an allow here is never one knight run refuses unasked.
    unasked = run.emulate_refusal(call, verified)
    if unasked is not None:
        print(f"refuse\n  - {t(unasked)}")
        return 2
    decision = gate.ask(call, verified)
    if decision.allow:
        print("allow")
        # knight gate check reaches no daemon either, so an allow for a call planned on knight-net says so, as the dry runs do.
        _dry_net_note(call, verified)
        return 0
    # A gate that could not answer at all judged nothing, so it is never printed as the gate's refusal.
    print("the gate could not answer" if decision.failure_class else "refuse")
    for reason in decision.reasons:
        print(f"  - {t(reason)}")
    if gate.down(decision.no_answer):
        # A decoy refusal made while the gate was down carries class decoy and the gate's decoy words, so this line
        # says what its failure class used to.
        print(gate.DOWN_LINE)
    return 2


def _catalog_refused(detail: str) -> int:
    """knight gate check's refusal of a call under a refused catalog, in run.py's fixed words, as knight run refuses
    it; the gate is never asked. The catalog's own message, which can name a tool or quote a line of the file, is shown
    through the terminal cleaning, as the gate's reasons are."""
    print("refuse")
    print(f"  - {t(run.CATALOG_REFUSED_REASON)}")
    print(f"    detail: {t(detail)}")
    return 2


def _replays(call: dict[str, Any]) -> bool:
    """Whether the call's profile has a finding input (run.replays); False for a call whose profile does not load, which
    the gate then judges as it stands."""
    lane, tool, prof = call.get("lane"), call.get("tool"), call.get("profile") or None
    if lane == "osint" or not isinstance(lane, str) or not isinstance(tool, str) or not isinstance(prof, str | None):
        return False
    try:
        return run.replays(profile.load(lane, tool, catalog_profile=prof))
    except profile.ProfileError:
        return False


def _exec_fields(call: dict[str, Any]) -> dict[str, Any]:
    """`{"exec_sha256": h}` for a call knight run would hash (run._execute); `{}` for an OSINT lookup, which carries none,
    and for a call the hash cannot read (no profile file, bad inputs), which the gate then judges without one. Raises
    the BindingError of a catalog the hash's read refused (its cause is one of run.CATALOG_UNREAD, tools.CatalogError
    among them), as run._execute tells that case apart, so knight gate check refuses the call instead."""
    lane, tool, prof, inputs = call.get("lane"), call.get("tool"), call.get("profile") or None, call.get("inputs") or {}
    if lane == "osint" or not isinstance(lane, str) or not isinstance(tool, str) or not isinstance(prof, str | None) or not isinstance(inputs, dict):
        return {}
    try:
        return {"exec_sha256": binding.exec_sha256(lane, tool, prof, inputs)}
    except binding.BindingError as exc:
        if isinstance(exc.__cause__, run.CATALOG_UNREAD):
            raise
        return {}


def _load_calls(path: Path) -> list[dict]:
    """A JSON array of calls, or JSON Lines with one call per line."""
    try:
        calls = onekey.calls(path.read_text(encoding="utf-8"))
    except onekey.FieldTwice as exc:
        raise run.RunError(f"{path} names one field twice in one object, so what a person reads need not be what runs: write it once") from exc
    except RecursionError as exc:
        raise run.RunError(f"{path} nests too deep to be read") from exc
    except OSError as exc:
        raise run.RunError(f"{path} cannot be read ({type(exc).__name__})") from exc
    except ValueError as exc:
        raise run.RunError(f"{path} is not sound JSON: it holds neither one array of calls nor one call on each line") from exc
    if not calls or not all(isinstance(c, dict) for c in calls):
        raise run.RunError(f"{path} holds no calls")
    return calls


# The most characters a batch dry run prints of a value from the calls file or a reason built from one.
DRY_SHOWN = 256


def _about(call: dict[str, Any], none: str | None = None) -> Any:
    """What a call or its chain entry is about, for a line a person reads: its target, or for a call on a binary, which has
    none, "binary" and the first 12 characters of its hash, as a plan's own list names it, and "cluster file" with its hash alike. `none` when it names neither.
    Untrusted as the call is: every caller cleans it for the terminal."""
    if call.get("target") is None and isinstance(call.get("artifact"), str):
        return f"binary {call['artifact'][:12]}"
    if call.get("target") is None and isinstance(call.get("cluster_file"), str):
        return f"cluster file {call['cluster_file'][:12]}"
    return call.get("target", none)


def _dry_shown(value: Any) -> str:
    """`value` cleaned for the terminal and cut to DRY_SHOWN characters, so no line carries unbounded file text."""
    text = t(value)
    return text if len(text) <= DRY_SHOWN else text[:DRY_SHOWN] + " (cut)"


# Checking an owner's proof writes it to the audit chain, so a dry run asks the gate nothing under letter or internal mode.
DRY_NOT_ASKED = "  gate: not asked, since this scope's targets need their owner's proof, which Knight checks and records only as a call runs"


# Why a dry run refuses a call for an engagement its verified scope does not name, in fixed words: the engagement is
# the file's own text.
DRY_OTHER_ENGAGEMENT = "the call does not name the engagement its verified scope is for; no evidence key is read for it"


def _dry_result(call: dict[str, Any], verified: dict[str, Any], pub: Path, per_target: int = dispatch.DEFAULT_PER_TARGET,
                of_plan: bool = False) -> run.Result:
    """The dry run of one call, or the refusal of a call that raises, so one bad call never stops the rest. It runs at
    the run's `per_target` (knight run --calls --dry-run --per-target), which decides a race call's share of the
    scope's rate (run.burst_refusal), so the dry run refuses the burst the run would refuse.

    A call that does not name the verified scope's engagement is refused first, before run.execute, as the run loop
    refuses it before any key of that engagement is read (keystore.scope_refusal); run.execute skips that check under
    dry_run. The call gets no reader, as the one-call dry run gets none: a replay call of the scope's own engagement
    opens that engagement's reader when it reads its finding, inside this guard, so a key that cannot be read refuses
    that call alone and the rest are still shown. `of_plan` says that the call is a plan's candidate, which names no plan
    yet (run.dry_of_plan).

    A raised refusal is named by its class alone, as knight ci names an unexpected exception: its text can quote a
    value from the calls file, such as a run id or a profile name, and a dry run prints nothing from the file raw."""
    if keystore.scope_refusal(call.get("engagement", ""), verified) is not None:
        return run.Result("refused", dict(call), reasons=[DRY_OTHER_ENGAGEMENT])
    try:
        return run.execute(dict(call), verified, pub, dry_run=True, per_target=per_target, **(run.dry_of_plan(call) if of_plan else {}))
    except Exception as exc:  # noqa: BLE001 - one bad call must not stop the dry run, as it does not stop the batch
        return run.Result("refused", dict(call), reasons=[f"the call does not build ({type(exc).__name__})"])


def _dry_ask(call: dict[str, Any], halted: dict[str, Any], prover: authorize.Prover) -> gate.Decision:
    """The gate's answer before the name lookup about a call a dry run built, with what its profile and inputs name
    (run.gate_fields: the class, and a capture call's sensor and keep word) and the daemon the scope plans for its lane and class,
    as the run loop hands them to the gate. `halted` is the verified scope with the halt file applied."""
    prof = profile.load(call["lane"], call["tool"], catalog_profile=call.get("profile"))
    gate_class = run.gate_fields(prof, call)
    # The daemon the signed scope plans for the call's lane and class, a capture call's own sensor, as the run loop's first ask names it.
    daemon = {"daemon": daemons.planned_daemon(call, halted, prof.tool_class)}
    return gate.ask({**call, **gate_class, **daemon}, prover.attach(halted, call.get("target"), call.get("artifact")))


# Printed beside the gate's answer for a call whose planned daemon is knight-net: a dry run reaches no daemon, so the
# gate's allow is not the whole answer for such a call. The words hold beside any answer the gate gives.
DRY_NET_UNCHECKED = "  daemon: knight-net; the daemon and its confinement are checked only when the call runs"


def _dry_net_note(call: dict[str, Any], halted: dict[str, Any]) -> None:
    """Print DRY_NET_UNCHECKED when the scope plans knight-net for the call's lane and class, as _dry_ask names the daemon."""
    if daemons.planned_role(call["lane"], halted, profile.planned_class(call.get("tool"), call.get("profile"))) == daemons.KNIGHT_NET:
        print(DRY_NET_UNCHECKED)


# Why a dry run asks the gate nothing about a call whose plan and rank its chain does not record: the run loop asks
# the gate about it as planned and then refuses it at its claim, so a dry run that printed the gate's allow would show
# as allowed a call the run refuses.
DRY_UNRECORDED = "  not checked: the call names a plan and rank this audit chain does not record, so a run refuses it at its plan claim"


def _dry_claim(call: dict[str, Any], built: dict[str, Any], halted: dict[str, Any], batched: bool) -> tuple[bool, str | None, bool]:
    """Whether the file's `call` names a plan, the plan claim's refusal of it before the gate or None, and whether
    the engagement's audit chain records that plan with a candidate at the call's rank.

    run.execute drops the plan reference and returns before the claim, so it is read here from the file's call, and
    the claim's two refusals before the gate are asked of `built`, the call run.execute built, as run._execute asks
    them, against the chain alone: decision.exec_drift for a call whose exec_sha256 moved since its plan was made,
    then decision.awaiting_signature for a rank its plan lists as waiting for a signature. Under --batch the second
    is not asked, since the batch would carry the call's approval, which a dry run does not check. Neither refuses a
    reference the chain does not record, which the claim refuses only after the gate, so that is read here too, from
    the verified chain (decision.plan_entry), read only. A check that raises refuses the call by its class alone, so
    one bad call never stops the rest.
    """
    try:
        ref = decision.plan_ref(call)
        if ref is None:
            return False, None, True
        refused = decision.exec_drift(built, ref, halted) or (None if batched else decision.awaiting_signature(built, ref, halted))
        entry = decision.plan_entry(audit.entries(built["engagement"]), ref["sha256"])
        candidates = entry["data"].get("candidates") if entry is not None else None
        recorded = isinstance(candidates, list) and any(isinstance(c, dict) and c.get("rank") == ref["rank"] for c in candidates)
        return True, refused, recorded
    except Exception as exc:  # noqa: BLE001 - one bad call must not stop the dry run, as it does not stop the batch
        return True, f"the call's plan claim cannot be checked ({type(exc).__name__})", True


# The heading of the plan claim's refusal of a call the gate allowed before the name lookup (_dry_plan_claim).
DRY_CLAIM_REFUSED = "  refused at the plan claim, which a run asks after the gate and the name lookup:"


def _dry_plan_claim(call: dict[str, Any], built: dict[str, Any], verified: dict[str, Any], pub: Path) -> str | None:
    """The run loop's own plan check of the file's planned `call`: why it refuses the call, or None when it passes.

    It is commit.check, called as run._execute calls it, read only, before the call's first container: on the verified
    chain, with no nonce, with the call's plan reference and the signed scope, and with `built`, the call run.execute
    built, marked planned as the run loop marks it. Under --batch the run loop also passes the plan entry the batch was
    signed against, and a dry run checks no batch, so it passes none. A check that raises refuses the call by its class
    alone, so one bad call never stops the rest.
    """
    try:
        ref = decision.plan_ref(call)
        if ref is None:
            return None
        verdict = commit.check(audit.entries(built["engagement"]), {**built, "planned": True}, nonce=None, ref=ref, verified_scope=verified, expect_entry=None, public_key=pub)
    except Exception as exc:  # noqa: BLE001 - one bad call must not stop the dry run, as it does not stop the batch
        return f"the call's plan claim cannot be checked ({type(exc).__name__})"
    return verdict.reason


def _dry_calls(calls: list[dict], verified: dict[str, Any], pub: Path, prover: authorize.Prover, batched: bool, per_target: int = dispatch.DEFAULT_PER_TARGET) -> int:
    """knight run --calls --dry-run (_dry_blocks). Exits 0 when the gate allows every call, else 2."""
    allowed, _, _ = _dry_blocks(calls, verified, pub, prover, batched, per_target=per_target)
    return 0 if allowed == len(calls) else 2


def _dry_blocks(calls: list[dict], verified: dict[str, Any], pub: Path, prover: authorize.Prover, batched: bool, first: int = 0,
                per_target: int = dispatch.DEFAULT_PER_TARGET) -> tuple[int, int, int]:
    """A batch dry run: one block per call, in the file's order, and nothing run, claimed or written.

    Each call goes through run.execute(dry_run=True), the path knight approve --call reads its hashes from, which
    returns before any key, claim, container or record. A call it builds is shown with its command, its argument hash
    and its exec_sha256, and the gate is asked about it as the run loop asks before the name lookup; the gate may
    still refuse the address the name resolves to. The gate is not asked when the scope's targets need their owner's
    proof, since checking one writes it to the audit chain. A call that names a plan is asked the plan claim's own
    refusals first and reaches the gate planned, as the run loop hands it (_dry_claim); one whose plan and rank this
    chain does not record is counted as not checked and the gate is not asked (DRY_UNRECORDED), since the run loop's
    claim refuses it after the gate. One the gate allows is then asked the run loop's own plan check (_dry_plan_claim),
    which may still refuse it, for a stale plan or a rank already claimed, and its refusal is printed in the run's
    words in place of the gate's allow. A dry run checks no approval and no batch, so the gate is asked about such a call
    without one; a lookup in the osint lane has no dry run and is counted as not checked. Every value from the file and
    every reason is shown through _dry_shown, and no other field of a call is printed, with one exception: the argv,
    which the harness built from the call, is shown whole, cleaned for the terminal (output.terminal) and never cut,
    since it is the command a run would start. A call whose gate answer is printed and whose planned daemon is
    knight-net gets one more line, DRY_NET_UNCHECKED, since a dry run reaches no daemon. Calls are numbered from
    `first`. Returns the counts allowed, refused and not checked.
    """
    # A halt file overrides the signed scope's initial value, as it does for every call that runs.
    halted = audit.apply_halt(verified)
    allowed = refused = unchecked = 0
    for n, call in enumerate(calls, first):
        named = f"{call.get('lane')}/{call.get('tool')}" + (f"/{call['profile']}" if call.get("profile") else "")
        print(f"call {n}: {_dry_shown(named)} on {_dry_shown(_about(call))}")
        if call.get("lane") == osint.LANE:
            print("  not checked: a lookup in the osint lane has no dry run")
            unchecked += 1
            continue
        if batched or "approval" in call:
            print("  approval: a dry run checks none, so the gate is asked about the call without one")
        if batched:
            print("  batch: a dry run checks no batch signature, so a run under --batch may still refuse the call")
        dry = _dry_result(call, verified, pub, per_target=per_target)
        if dry.status != "dry_run":
            print("  refused before the gate:")
            for reason in dry.reasons:
                print(f"    - {_dry_shown(reason)}")
            refused += 1
            continue
        print(f"  argv: {t(' '.join(dry.argv))}")
        print(f"  args_sha256: {dry.call['args_sha256']}")
        print(f"  exec_sha256: {dry.call['exec_sha256']}")
        planned, claim, recorded = _dry_claim(call, dry.call, halted, batched)
        if claim is not None:
            print("  refused before the gate:")
            print(f"    - {_dry_shown(claim)}")
            refused += 1
            continue
        if not recorded:
            print(DRY_UNRECORDED)
            unchecked += 1
            continue
        if authorize.Prover.wanted(halted):
            print(DRY_NOT_ASKED)
            unchecked += 1
            continue
        verdict = _dry_ask({**dry.call, **run.planned_as(dry.call["engagement"], decision.plan_ref(call))} if planned else dry.call, halted, prover)
        claimed = _dry_plan_claim(call, dry.call, verified, pub) if planned and verdict.allow else None
        if claimed is not None:
            print(DRY_CLAIM_REFUSED)
            print(f"    - {_dry_shown(claimed)}")
            refused += 1
            continue
        # A gate that could not answer at all judged nothing, so it is never printed as the gate's refusal.
        answer = "allow" if verdict.allow else "the gate could not answer" if verdict.failure_class else "refuse"
        print(f"  gate, before the name lookup: {answer}")
        for reason in verdict.reasons:
            print(f"    - {_dry_shown(reason)}")
        if gate.down(verdict.no_answer):
            print(f"  {gate.DOWN_LINE}")
        _dry_net_note(dry.call, halted)
        allowed += verdict.allow
        refused += not verdict.allow
    shown = f", {unchecked} not checked" if unchecked else ""
    print(f"dry run: {len(calls)} calls, {allowed} allowed, {refused} refused{shown}; nothing ran and nothing was written")
    return allowed, refused, unchecked


def _note_lines(result: run.Result | osint.Result) -> list[str]:
    """The one fixed line beneath a notebook call whose note, named by its entry, could not be put in its slot after
    that entry was written (run.Result.note_dropped); none for any other call. An osint lookup's result carries none.
    Then the line of a refused call that typed a secret (_typed_line), and that of a browse with requests still open."""
    return [*([run.NOTE_UNWRITTEN_LINE] if getattr(result, "note_dropped", None) else []), *_typed_line(result), *_open_line(result)]


def _open_line(result: run.Result | osint.Result) -> list[str]:
    """How many requests a done browse or signed-in flow left open. The status and the exit code stay, since a page that polls
    always leaves one open."""
    left = getattr(result, "requests_open", 0)
    return [f"{run.counted(left, 'request was', 'requests were')} still open when the browser ended, so the record does not hold the whole answer"] if left else []


# Said once beneath a refused call one of whose typed values looks like a secret: it stands in the shell's
# history and in the sealed run record, and nowhere in the chain. It quotes nothing.
TYPED_LINE = "a value you typed looks like a secret; it was kept out of the audit chain; change it if it is real"
# Said in its place when the search for one raised, so nobody knows (loot.UNSEARCHED).
UNSEARCHED_LINE = "what you typed could not be searched for secrets, so the reason in the audit chain leaves it out; change it if a secret was in it"


def _typed_line(result: run.Result | osint.Result) -> list[str]:
    """TYPED_LINE for a refused or halted call that typed a secret, but for one typed as its lane, tool or run id, which
    the entry holds as it is; UNSEARCHED_LINE when the search for one raised."""
    if result.status not in ("refused", "halted"):
        return []
    try:
        secrets = loot.typed_secrets(result.call)
    except Exception:  # noqa: BLE001 - the call is recorded, and its other lines and the exit code still come
        return [UNSEARCHED_LINE]
    return [TYPED_LINE] if secrets and not any(result.call.get(field) in secrets for field in ("lane", "tool", "run_id")) else []


def _finder_lines(result: run.Result | osint.Result) -> list[str]:
    """The lines beneath a finished parameter finder call: the page it asked, its length as it is and with a random name, the
    run's counts, where a name may still be hidden, and each name that changed the page. No other command shows them, and the
    records name no page, so the call's own stands here. The last line is always there: a filter's one page for everything,
    or a sign-in form that honours a name of its own, reads as the page (parse.param_finder_v1)."""
    records = getattr(result, "web_checks", None)
    if result.call.get("tool") != "param-finder" or not records:
        return []
    page, *names = records
    inputs = result.call.get("inputs")
    asked = t(inputs.get("page", "?") if isinstance(inputs, dict) else "?")
    both = f"{page['length']} bytes, and {page['control_length']} with a random name"
    lines = [f"{asked} answered {page['status']} with {both}; {page['names']} names tried in {page['requests']} requests, "
             f"{len(names)} change it, {page['unresolved']} groups unexplained"]
    if {"length", "body"} & set(page["changed"]):  # a page that only repeats the values it was sent hides nothing
        lines.append(f"random names alone change its {', '.join(page['changed'])}, so a name may be hidden behind that")
    if page["unresolved"]:
        groups = "1 group" if page["unresolved"] == 1 else f"{page['unresolved']} groups"
        lines.append(f"{groups} changed it while no single name did, so a name may be hidden there")
    lines += [f"{t(one['name'])} changes {', '.join(one['changed'])} (status {one['status']}, {one['length']} bytes; without it "
              f"{one['control_status']}, {one['control_length']} bytes)" for one in names]
    return [*lines, f"check that {both}, is the page you meant: a block page or a sign-in form that answers 200 reads the same"]


def _kept_lines(result: run.Result | osint.Result) -> list[str]:
    """The line beneath a finished call of a tool Knight has no reader for: what was kept, and that nothing was read out of it."""
    records = getattr(result, "kept_output", None)
    if not records:
        return []
    kept = records[0]
    return [f"its output is sealed as it came, {kept['bytes']} bytes in {kept['lines']} lines{'' if kept['text'] else ', not text'}; Knight has no "
            "reader for this tool, so it made no finding of it and says nothing of what it holds; knight output shows it by the call's id"]


def _cleanup_lines(result: run.Result | osint.Result) -> list[str]:
    """The lines beneath a call's status when its daemon did not confirm its containers were removed: the record's
    `cleanup` text, cleaned through t(), then the two commands that clear what may still run. A call that finished
    otherwise says nothing of it on the terminal, though section 9 of its report does. A batch hands back osint.Result
    for a lookup, which carries no `cleanup`, so a lookup gets no line here. A call whose run then confirmed its
    containers gone (run.Result.released, reconcile.settle_own) says that in place of the two commands, whether or not
    it has cleanup text (a timeout kill nobody confirmed has only its reason)."""
    cleanup = getattr(result, "cleanup", None)
    released = getattr(result, "released", None)
    if released is not None:
        # With or without cleanup text: a timeout kill nobody confirmed has none, only its reason.
        said = [f"the call finished, but its daemon did not confirm its containers were removed: {t(cleanup)}"] if cleanup else []
        return [*said, f"the run then checked again and its daemon lists none of this call's containers, so audit chain entry {released} "
                       "released the call's address and claim"]
    if not cleanup:
        return []
    engagement = shlex.quote(str(result.call.get("engagement", "")))
    return [f"the call finished, but its daemon did not confirm its containers were removed: {t(cleanup)}",
            f"a container of this call may still run; once this command has ended, knight reconcile {t(engagement)} removes "
            f"it, or knight halt {t(engagement)} --reason 'a call may still run' stops the engagement and kills it"]


def _earlier_left_lines(result: run.Result | osint.Result, chains: dict[str, list[dict[str, Any]] | None] | None = None) -> list[str]:
    """One line for each earlier call on this call's daemon whose start is still open because its daemon did not
    confirm its containers were removed (`unstopped`), named by its chain entry. It is information only: it refuses
    nothing and changes no status, exit or record. It reads the verified chain (audit.entries), and a chain that does
    not verify gives no line, so a finished call is never turned into a traceback by the line beneath it.

    The call's own entry is the one that names its record; a call recorded with no daemon (refused before it asked
    one) gets no line, and a call still running has no `call` entry yet, so it is never named."""
    if not isinstance(result, run.Result) or result.record is None:
        return []
    engagement = str(result.call.get("engagement", ""))
    # A batch passes one dict for all its rows, so each engagement's chain is read and verified once per batch, not once
    # per row. None stands for a chain that did not verify.
    chains = {} if chains is None else chains
    if engagement not in chains:
        try:
            chains[engagement] = audit.entries(engagement)
        except (OSError, ValueError, audit.AuditError):
            chains[engagement] = None
    entries = chains[engagement]
    if entries is None:
        return []
    calls = [e for e in entries if e.get("kind") == "call" and isinstance(e.get("data"), dict)]
    mine = next((e for e in reversed(calls) if e["data"].get("record") == result.record.name), None)
    if mine is None:
        return []
    daemon, seq = mine["data"].get("daemon"), mine["seq"]
    if not isinstance(daemon, dict) or not isinstance(daemon.get("id"), str):
        return []
    still_open = {e.get("seq") for e in audit.open_starts(entries)}
    quoted = shlex.quote(engagement)
    return [f"an earlier call at audit chain entry {e['seq']} left a container on this call's daemon whose removal was not confirmed; "
            f"knight reconcile {t(quoted)} removes it once no process holds that call, or knight halt {t(quoted)} --reason 'a call may still run' kills it"
            for e in calls
            if e["seq"] < seq and e["data"].get("unstopped") is True and type(e["data"].get("start_entry")) is int
            and e["data"]["start_entry"] in still_open
            and isinstance(e["data"].get("daemon"), dict) and e["data"]["daemon"].get("id") == daemon["id"]]


# A scope's hash as --expect-scope takes it: the 64 lowercase hex characters decision.scope_sha256 gives, matched in full.
SCOPE_SHA256 = re.compile(r"[0-9a-f]{64}")
# What --expect-scope does on each command that takes it, before what that command adds.
EXPECT_SCOPE_HELP = "refuse to start unless the verified scope's SHA-256, the hash a plan records for its scope, is this one"


def _expect_scope(args: argparse.Namespace) -> str | None:
    """The hash --expect-scope names, or None when the option was not given. A value that is no SHA-256 in lowercase hex
    is refused here, before the scope file is read, so a mistyped hash is never taken for a scope signed again."""
    expected: str | None = getattr(args, "expect_scope", None)
    if expected is not None and SCOPE_SHA256.fullmatch(expected) is None:
        raise scope.ScopeError("--expect-scope takes a scope's SHA-256, 64 lowercase hex characters")
    return expected


def _verify_expected(scope_path: Path, pub: Path, expected: str | None, read_only: bool = False) -> dict[str, Any]:
    """The scope file verified and held to --expect-scope, with nothing written for a scope that is not the expected one.

    The file is read once: scope.verify compares the hash of what it read (decision.scope_sha256, the hash a plan
    records for its scope) before its passkey half writes anything, and a scope signed under another hash is
    refused there (scope.AnotherScope, a ScopeError), its passkey half checked with nothing written. So a scope swapped in after that read is never the one the
    command acts on, and an ordinary verify, which may write the first pin of its passkey approvers, the note that it
    starts without the pin other engagements here have and the passkey settings in force, writes none of them for a
    scope that is not the expected one.

    knight run and knight verify hold the scope to it at the start, so a command started under another scope than
    --expect-scope names makes no call. knight run --calls and knight verify call it again in the recheck they hand the dispatcher,
    and there the error revokes the run credential at the next call or renewal
    (credential.py `_verified_again`), as a scope that stopped verifying does, and it is never retried, since ScopeError is
    none of credential.TRANSIENT. The revocation's reason is this error's own words. A revoked
    credential starts no further call; a tool already running runs to its end (dispatch.py), unless the owner's side, asked behind
    the revocation, kills it (credential.RunCredential._asks). Without the option each
    call and each renewal takes the scope that verifies as it stands then (dispatch.execute_many). knight plan hands the hash to the planner, which holds its own
    one read of the scope file to it (plan.make), and its dry run checks the second read it makes here.
    """
    return scope.verify(scope_path, pub, read_only=read_only, expected=expected)


# Why a retest's calls end when the scope is signed again under them, with no --expect-scope given.
RETEST_SCOPE = "the scope was signed again with another content during this retest, whose entry names the one it began with; run the retest again"


def _reads_again(args: argparse.Namespace, prover: authorize.Prover, expected: str | None, retest_of: dict[str, Any] | None = None) -> dict[str, Any]:
    """The scope file as a run's calls and renewals read it again, held to --expect-scope, with its owner's side asked
    (Prover.recheck). `retest_of` is the scope a retest began with, which its entry names (verifier.plan_retest), so each of its
    calls runs under that scope or not at all, and a retest under another confirms nothing.

    Another scope ends the run, however well it verifies: the run credential is revoked in memory at once, so nothing starts,
    and asks the owner's side behind that and before any entry (credential.RunCredential._asks). A retest's scope signed as halted
    is handed on, and the credential refuses it as one (RunCredential._read)."""
    read = _verify_expected(Path(args.scope), Path(args.pub), expected)
    if retest_of is not None and read.get("halted") is False and decision.scope_sha256(read) != decision.scope_sha256(retest_of):
        raise scope.AnotherScope(RETEST_SCOPE, read)
    return prover.recheck(read)


def _moved_alone(args: argparse.Namespace, expected: str | None, judged: dict[str, Any]) -> tuple[str, bool] | None:
    """For one call alone, which has no run credential to ask (credential.RunCredential.moved): why it must not start under the scope
    `judged` it was checked with, asked once what it needs is ready, since an image can take half an hour to build. The scope file is
    verified again and must say the same: one that no longer verifies, or cannot be read, starts nothing either."""
    try:
        now = _verify_expected(Path(args.scope), Path(args.pub), expected)
    except Exception as exc:  # noqa: BLE001 - a scope that cannot be read or does not verify starts nothing, whatever it raised, and the refusal is recorded
        return f"the scope was read again before the call started, and it does not hold: {exc}", True
    return None if scope.canonical_bytes(now) == scope.canonical_bytes(judged) else (credential.SCOPE_MOVED, False)


# What a call --heed-pause handed back prints, in run and verify alike.
HEED_HELD = "not started: knight pause holds this engagement"


def _heeding(args: argparse.Namespace, engagement: str) -> dict[str, Any]:
    """The dispatcher's hold for --heed-pause, or nothing: asked before each call is taken and again up to its first chain
    write (dispatch.execute_many), it looks at knight pause's flag (campaign.flagged), so no call starts under a pause and
    one that started runs to its end."""
    return {"hold": lambda: not campaign.flagged(engagement)} if getattr(args, "heed_pause", False) else {}


def _heed_option(cmd: argparse.ArgumentParser) -> None:
    cmd.add_argument("--heed-pause", action="store_true", help="start no further call while knight pause holds the engagement: the calls not started yet are handed back "
                     f"with nothing recorded, and the exit is {campaign.RUN_HELD}; the campaign loop gives it to each command it starts. Without it a command typed by hand runs on")


def _run(args: argparse.Namespace) -> int:
    expected = _expect_scope(args)
    if getattr(args, "detach", False):
        return _detach(args)
    classed = [flag for attr, flag in DETACH_CLASSES if getattr(args, attr, False)]
    if classed:
        raise run.RunError(f"{' and '.join(classed)} set the class of calls knightd queues, so they go with --detach")
    # A batch dry run verifies the scope read only, as knightd does: a verify that would write the passkey state
    # refuses instead, so the dry run writes nothing.
    verified = _verify_expected(Path(args.scope), Path(args.pub), expected, read_only=bool(args.calls and args.dry_run))
    if args.calls and (args.call or args.approval):
        raise run.RunError("--calls runs a batch; --call and --approval are for one call")
    if args.batch and args.approval:
        raise run.RunError("give --approval for one call or --batch for a signed plan, not both")
    if getattr(args, "heed_pause", False) and (not args.calls or args.dry_run):
        raise run.RunError("--heed-pause goes with --calls, and not with --dry-run, which starts nothing")
    batch_doc = batch.load(Path(args.batch)) if args.batch else None
    # One prover per run: owner proofs are checked at the first call to each target and again once they are due.
    prover = authorize.Prover(Path(args.scope), public_key=Path(args.pub))
    if args.calls:
        calls = _load_calls(Path(args.calls))
        if args.dry_run:
            return _dry_calls(calls, verified, Path(args.pub), prover, batch_doc is not None, per_target=args.per_target)
        # Why each worker of the dispatcher died: its calls left are refused unrecorded, so the run exits RUN_ERROR.
        died: list[str] = []
        heeding, taken = _heeding(args, str(verified.get("engagement", ""))), set[int]()
        if heeding:
            heeding["on_take"] = taken.add
        try:
            results = dispatch.execute_many(
                calls,
                verified,
                Path(args.pub),
                workers=args.workers,
                per_target=args.per_target,
                ledger_path=Path(args.ledger) if args.ledger else None,
                allow_rootful=args.allow_rootful,
                # Each renewal re-reads and re-verifies the scope file from disk, and checks again any owner proof that is due.
                # With --expect-scope a scope that verifies and is another raises, which revokes the run credential.
                recheck=lambda: _reads_again(args, prover, expected),
                batch_doc=batch_doc,
                prover=prover,
                # A replay call reads its finding through a reader unlocked here, before the first call: the run never asks.
                reader=run.replay_reader(calls, str(verified.get("engagement", ""))),
                on_died=died.append,
                settle_by=dispatch.settle_deadline(verified),
                **heeding,
            )
        except Exception as exc:
            # The dispatcher raises after a worker died only when a worker thread could not start, once the workers
            # it started have run their calls; an error before any call kills no worker and goes up as before.
            if not died:
                raise
            print(f"error: the dispatcher stopped ({t(died[0])}): {t(exc)}", file=sys.stderr)
            return campaign.RUN_ERROR
        # The calls a pause handed back: never taken, or taken and stopped before their first chain write. No refusal: Knight
        # refused none of them and the chain names none, so they are counted apart. After a worker died nothing says which.
        back = {n for n, r in enumerate(results) if isinstance(r, dispatch.HeldBack) or n not in taken} if heeding and not died else set[int]()
        chains: dict[str, list[dict[str, Any]] | None] = {}
        for n, r in enumerate(results):
            if n in back:
                print(f"{n:>3}  {'held':<8} {t(r.call.get('tool', '?'))} {t(_about(r.call, '?'))}  {HEED_HELD}")
                continue
            cut = failure.partial(getattr(r, "partial", None)) if r.status == "done" else None
            print(f"{n:>3}  {PARTIAL if cut else r.status:<8} {t(r.call.get('tool', '?'))} {t(_about(r.call, '?'))}  {cut or t('; '.join(r.reasons))}")
            for line in [*run.key_lines(r), *_note_lines(r), *_finder_lines(r), *_kept_lines(r), *_cleanup_lines(r), *_earlier_left_lines(r, chains)]:
                print(f"       {line}")
            # A call that ended unstopped on knight-net's daemon: what may still stand there, beneath its row and the
            # cleanup lines above, in their indent. An osint lookup's result has no standing, since it runs no container.
            for line in getattr(r, "standing", ()):
                print(f"       {t(line)}")
        ran = [r for n, r in enumerate(results) if n not in back]
        cuts = sum(r.status == "done" and getattr(r, "partial", None) is not None for r in ran)
        counts = {s: sum(r.status == s for r in ran) for s in ("done", "refused", "failed", "halted")}
        counts["done"] -= cuts
        print(", ".join(f"{v} {k}" for k, v in counts.items()) + (f", {cuts} {PARTIAL}" if cuts else "") + (f", {len(back)} held" if back else ""))
        infra = sum(r.status == "refused" and r.failure_class in failure.INFRASTRUCTURE for r in ran)
        if infra:
            # Knight's own failures: neither the run credential nor the injection pause counted them.
            print(f"{infra} of the refused calls were refused as infrastructure and not counted against the run")
        downs = sum(r.status == "refused" and gate.down(r.gate_no_answer) for r in results)
        if downs:
            # A decoy refusal made while the gate was down carries class decoy, so the count above leaves it out. It
            # takes in a call Knight could not match against the decoys (gate.UNMATCHED), which may name no decoy.
            print(f"{downs} of the refused calls were stopped as a decoy, or as a call Knight could not match against the decoys, while {gate.DOWN_LINE}")
        if results.paused:
            # No prompt: the run stopped itself, and the operator decides what happens next.
            print(f"ALERT: {dispatch.PAUSED}. The gate refused {dispatch.PAUSE_AFTER_REFUSALS} or more calls or withheld lookups, which planted content steering the run would cause. Read knight audit attempts and check the targets; the run id stays refused until knight audit acknowledge, or start a new run.", file=sys.stderr)
        # The campaign loop's supervisor reads these exits (campaign.py names each). A refusal outranks a failed call,
        # so a failed call never hides a refusal the chain does not hold from the supervisor's check.
        if counts["halted"]:
            return campaign.RUN_HALTED
        if died:
            return campaign.RUN_ERROR
        if counts["refused"]:
            return campaign.RUN_REFUSED
        if results.unwritten:
            # Named on the screen as the run ended: the chain does not say why it stopped, so it never ends as done.
            return campaign.RUN_ERROR
        if back:
            return campaign.RUN_HELD
        return campaign.RUN_FAILED if counts["failed"] or cuts else campaign.RUN_DONE
    if not args.call:
        raise run.RunError("give --call for one call or --calls for many")
    call = approval.load_json(Path(args.call), "call")
    signed = approval.load_json(Path(args.approval), "approval") if args.approval else None
    result = run.execute(
        call,
        verified,
        Path(args.pub),
        approval_doc=signed,
        ledger_path=Path(args.ledger) if args.ledger else None,
        allow_rootful=args.allow_rootful,
        dry_run=args.dry_run,
        batch_doc=batch_doc,
        prover=prover,
        reader=None if args.dry_run else run.replay_reader([call], str(verified.get("engagement", ""))),
        scope_moved=None if args.dry_run else lambda: _moved_alone(args, expected, verified),
    )
    if result.status == "dry_run":
        # The call with its argument hash and exec_sha256, the two hashes `knight approve` signs.
        print(json.dumps(result.call, indent=2))
        print("argv: " + t(" ".join(result.argv)), file=sys.stderr)
        return 0
    # A call that finished without doing all it was asked is never told as done, by its first line or by its exit.
    print(failure.partial(result.partial) or result.status)
    for reason in result.reasons:
        print(f"  - {t(reason)}")
    if gate.down(result.gate_no_answer):
        print(gate.DOWN_LINE)
    for line in [*run.key_lines(result), *_note_lines(result), *_finder_lines(result), *_kept_lines(result), *_cleanup_lines(result), *_earlier_left_lines(result)]:
        print(f"  - {line}")
    # A call that ended unstopped on knight-net's daemon: after the cleanup text above, the daemon, and that the daemon
    # takes no further call until it is recreated, in the same list. The status and the exit below are the call's as before.
    for line in result.standing:
        print(f"  - {t(line)}")
    if result.evidence_sha256:
        print(f"evidence: {result.evidence_sha256}")
    if result.assets is not None:
        print(f"assets: {len(result.assets)} port records (knight assets {t(result.call['engagement'])} {t(result.call['run_id'])})")
    print(f"record: {result.record}")
    return 1 if result.partial is not None else {"done": 0, "refused": 2, "halted": 3}.get(result.status, 1)


def _authorize_token(args: argparse.Namespace) -> int:
    print(authorize.new_token())
    print("put it under authorization.token in the scope, then sign the scope", file=sys.stderr)
    return 0


def _authorize_record(args: argparse.Namespace) -> int:
    from datetime import UTC, datetime

    sc = scope.load(Path(args.scope))
    auth = sc.get("authorization") if isinstance(sc.get("authorization"), dict) else {}
    token = auth.get("token")
    if not isinstance(token, str) or not authorize.TOKEN.fullmatch(token):
        raise authorize.AuthorizationError(f"{args.scope} has no authorization.token; make one with knight authorize token")
    if args.expires:
        expires = args.expires
    else:
        try:
            expires = datetime.fromisoformat(str((sc.get("window") or {}).get("end")).replace("Z", "+00:00")).astimezone(UTC).strftime(authorize.STAMP)
        except ValueError as exc:
            raise authorize.AuthorizationError("the scope window has no end to use as the record's expiry; give --expires") from exc
    if not authorize.RECORD.fullmatch(f"v=knight1; scope={'0' * 64}; expires={expires}"):
        raise authorize.AuthorizationError(f"--expires {expires!r} must read YYYY-MM-DDTHH:MM:SSZ")
    value = authorize.record_value(sc, expires)
    well_known = {authorize._canonical(h) for h in auth.get("well_known") or [] if isinstance(h, str)}
    mode = auth.get("mode")
    admin: list[str] = []
    if mode == "internal":
        # The administrator's list as the harness would read it; a list refused whole frees nothing.
        try:
            admin = ranges.admin_ranges()
        except ranges.RangesError:
            admin = []
    print(f"authorization summary SHA-256: {authorize.summary_sha256(sc)}")
    # The client's choices the record binds (decision 0030, OQ5), each as the summary holds it, or what its absence reads as.
    roe = authorize.summary(sc)

    def bound(key: str, absent: str) -> str:
        return json.dumps(roe[key], sort_keys=True) if key in roe else absent

    print("\nThe record binds the client's choices in the rules of engagement; a change to any of them needs a new owner's record:")
    print(f"  autonomy: {bound('autonomy', 'left out, so every exploit and capture call needs a signed approval')}")
    print(f"  standing_approvals: {bound('standing_approvals', 'none')}")
    print(f"  capture: {bound('capture', 'none')}")
    for field, words in (("capture_sensors", "which machine records each segment"), ("capture_consent", "how much of each packet each owner agreed to")):
        if field in roe:
            print(f"  {field}, {words}: {bound(field, '')}")
    if "disguise_accepted" in roe:
        # The targets whose client accepted a disguised crawl, which the gate reads, printed only
        # for a scope that has the key, so the output for every other scope is unchanged.
        print(f"  disguise_accepted, targets that accept a disguised crawl: {bound('disguise_accepted', '')}")
    print(f"  techniques: {bound('techniques', 'not listed, so letter mode refuses every call' if mode == 'letter' else 'not listed')}")
    print(f"  authorization.recheck_minutes: {bound('recheck_minutes', f'{authorize.DEFAULT_RECHECK_MINUTES} by default')}")
    if "campaign" in roe:
        # The campaign loop's goal and budgets, which the record binds only for a scope that has the block.
        print(f"  campaign: {bound('campaign', '')}")
        print(f"  limits, the loop limits alone: {bound('loop_limits', '')}")
    if "obtain" in roe:
        # The second tier's consent, which the record binds only for a scope that has the block or accepts a risk.
        print(f"  obtain, the second tier's consent: {bound('obtain', '')}")
    if "osint_may_hear" in roe:
        # In words first, since a name and a hash tell an owner nothing of who a service is.
        print("  osint.may_hear, who may learn the client's name from a program:")
        for line in services.summary_parts(sc)[:-1]:
            print(f"    {t(line)}")
        print(f"    as the record binds it: {bound('osint_may_hear', '')}")
    if "provider_risk_accepted" in roe:
        print(f"  ai_endpoints that accept their provider's risk: {bound('provider_risk_accepted', '')}")
    for entry in sc.get("targets") or []:
        if mode == "internal" and isinstance(entry, str) and ranges.free_entry(entry, admin):
            where = "inside the private ranges" if ranges.free_entry(entry, []) else "on the administrator's list"
            print(f"\n{t(entry)}: {where}, which internal mode reaches with no proof.")
        elif authorize.is_address(entry):
            net = ipaddress.ip_network(authorize._canonical(entry), strict=False)
            names = authorize.reverse_names(entry)
            if authorize._attest_only(net):
                print(f"\n{t(entry)}: a private, loopback, link local or carrier shared range has no DNS record to check; attest it under authorization.attested.")
            elif authorize._translated(net):
                print(f"\n{t(entry)}: carries or translates other addresses (IPv4-mapped, 6to4, Teredo or NAT64), which letter mode refuses; list the range of the host behind it.")
            elif not names:
                print(f"\n{t(entry)}: wider than /{authorize.REVERSE_PARENT[net.version]}, the widest range one reverse DNS zone record proves; list the client's blocks one by one.")
            else:
                print(f"\n{t(entry)}: the owner publishes this TXT record in the reverse DNS zone (at the first name, or at the second for the whole zone). An attestation of a public range is kept as supporting evidence only.")
                for name in names:
                    print(f"  name:  {authorize.record_name(token, name)}")
                print(f"  value: {value}")
        elif authorize._canonical(entry) in well_known:
            print(f"\n{t(entry)}: the owner serves this one line at https://{t(authorize._canonical(entry))}{authorize.WELL_KNOWN_PATH}")
            print(f"  {value}")
            print(f"  Knight looks for the name's own TXT record first, at {authorize.record_name(token, authorize._canonical(entry))}, with this value; it proves the name with its zone's strength, and the file alone opens recon and scan only.")
            if mode == "letter":
                print("  When it is served from the address Knight connects to for it, the same file proves that address for web calls that name the host.")
            elif mode == "internal":
                print("  When it is served from the address Knight connects to for it, the same file proves that address for web calls that name the host, where the name resolves outside the private ranges and the administrator's list.")
        else:
            print(f"\n{t(entry)}: the owner publishes this TXT record (here, or at a parent domain up to the registrable domain)")
            print(f"  name:  {authorize.record_name(token, authorize._canonical(entry))}")
            print(f"  value: {value}")
    reverse = f"A public address needs this record in its reverse DNS zone, at _<token>._knight-authorization.<reverse name> for the address or its /{authorize.REVERSE_PARENT_V4} (IPv4) or /{authorize.REVERSE_PARENT_V6} (IPv6); for a host listed under authorization.well_known, the file served from the address proves it for web calls that name that host."
    if mode == "internal":
        print(f"\nIn internal mode, when a name resolves outside the private ranges and the administrator's list, the address Knight connects to for it (the lowest address every resolver returned for it) needs its owner's proof too, as in letter mode: attest a carrier shared range it uses under authorization.attested. {reverse}")
    if mode == "letter":
        print(f"\nIn letter mode the address Knight connects to for each of these names (the lowest address every resolver returned for it) needs its owner's proof too: attest each private range the names' addresses use under authorization.attested. {reverse}")
    if args.summary_out:
        Path(args.summary_out).write_bytes(authorize.summary_bytes(sc))
        print(f"\nwrote the summary to {args.summary_out}. Optional co-signature: the client runs")
        print(f"  ssh-keygen -Y sign -f <their key> -n {authorize.COSIGN_NAMESPACE} {args.summary_out}")
        print(f"publishes their public key as a TXT record at _{token}._knight-key.<domain>, and sends back the .sig file; save it as {args.scope}{authorize.COSIGN_SUFFIX}")
    return 0


def _authorize_check(args: argparse.Namespace) -> int:
    from datetime import UTC, datetime

    verified = scope.verify(Path(args.scope), Path(args.pub))
    prover = authorize.Prover(Path(args.scope), public_key=Path(args.pub))
    if not prover.wanted(verified):
        print(f"authorization mode {t((verified.get('authorization') or {}).get('mode'))} needs no proof from the owner")
        return 0
    # internal mode reaches the private ranges and the administrator's list with no proof, and judges a name at the
    # address it resolves to, so only an address entry outside them fails the check (decision 0030).
    internal = prover.internal(verified)
    admin = prover.admin_ranges(verified) if internal else []
    failed = 0
    for entry in verified.get("targets") or []:
        if internal and isinstance(entry, str) and ranges.free_entry(entry, admin):
            where = "inside the private ranges" if ranges.free_entry(entry, []) else "on the administrator's list"
            print(f"{t(entry)}: {where}, which internal mode reaches with no proof")
            continue
        p = prover.proof(verified, entry, fresh=True)
        if not authorize.holds(p):
            named = internal and not authorize.is_address(entry)
            failed += 0 if named else 1
            print(f"{t(entry)}: NOT accepted ({t(p['method'])}): {t(p.get('reason'))}")
            if named:
                print("  needed only when it resolves outside the private ranges and the administrator's list")
        elif p["method"] == "attested":
            # Only a private, loopback, link local or carrier shared range holds on an attestation; no registry holds it.
            print(f"{t(entry)}: attested by a person, which stands alone for this range (registry {t(p.get('registry'))})")
        else:
            print(f"{t(entry)}: verified by Knight ({t(p['method'])}, DNSSEC {t(p['dnssec'])}) at {t(p['name'])} until {t(p['expires'])}")
            co = p.get("cosignature") or {}
            if co.get("status") != "absent" and co:
                print(f"  client co-signature: {t(co.get('status'))}{': ' + t(co.get('reason')) if co.get('reason') else ''}")
        if authorize.holds(p):
            # The gate opens call classes by the proof's strength (decision 0030).
            print(f"  strength {t(p.get('strength'))}: {authorize.opens(p.get('strength'))}")
        if not authorize.is_address(entry):
            # Fetched from the address the name screens to, never by name through this machine's lookup.
            contact = prover.security_txt(verified, entry, datetime.now(UTC))
            audit.append(verified["engagement"], "contact_check", {"entry": entry, **contact})
            if contact.get("found"):
                state = "current" if contact.get("current") else "expired or undated"
                print(f"  security.txt ({state}) contacts: {t(', '.join(contact.get('contacts') or [])) or 'none listed'}")
            else:
                print(f"  no security.txt ({t(contact.get('reason'))}); recorded, not refused")
    if prover.required(verified):
        # Letter mode runs only while a signed callback record for this summary confirms the signer's authority (decision 0030).
        state = prover.authority(verified)
        if state.get("confirmed") is True:
            print(f"\nphone callback: confirmed the signer's authority, recorded at audit chain entry {t(state.get('entry'))} for the call at {t(state.get('at'))}")
        else:
            print(f"\nphone callback: NOT confirmed, so every letter mode call is refused: {t(state.get('reason'))}")
        # Where the deciding record's personal details stand, read without opening them: the record decides the same
        # once they are erased or missing, and one in the old format, which holds them in clear, decides nothing.
        line = _callback_details(verified, Path(args.pub))
        if line:
            print(line)
    # A reply through this contact is not the phone callback, which is a separate record (docs/trust/owner-contact-check.md).
    print("\nSend this through the owner's published contact. The reply is yours to keep and is not the phone callback, which is a separate record. Knight sends nothing:")
    print(f"  {t(authorize.confirmation(verified))}")
    return 2 if failed else 0


_CALLBACK_DETAILS = {
    "sealed": ("  the personal details of that record (who confirmed, their title, who called, the number and where it is published) "
               "are sealed under the engagement's evidence key, and Knight decides without opening them"),
    "erased": ("  the personal details of that record were erased: the engagement's evidence key is destroyed, so nothing can open them, "
               "and the record still verifies and still decides"),
    "erased_here": ("  the personal details of that record were erased from this disk, where the engagement's evidence key is destroyed, "
                    "and the record still verifies and still decides; they are not erased from backups close cannot reach: {backups}"),
    "closing": ("  the engagement is closed, but its wrapped evidence key is still on this disk, so the personal details of that record are "
                "not erased yet: run knight engagement close {engagement} again to finish; the record still verifies and still decides"),
    "missing": ("  the sealed personal details of that record are missing from the engagement's evidence, though its evidence key is kept; "
                "the record still verifies and still decides"),
    "clear": ("  the personal details of that record sit in clear in the audit chain, which is append-only, so they stay there, "
              "after knight engagement close too"),
    "unknown": "  the sealed personal details of that record could not be looked for: {why}; the record still verifies and still decides",
}


def _callback_details(verified: dict, pub: Path) -> str | None:
    """The line knight authorize check prints about the personal details of the phone callback that decides, or of the
    record in the old format the reason names when none decides; None when there is no such record or the chain does
    not verify, which the callback line already says."""
    from knight import close

    try:
        entries = audit.entries(str(verified.get("engagement", "")))
    except (audit.AuditError, OSError, UnicodeDecodeError, ValueError):
        return None
    entry = callback.held(entries, verified, pub) or callback.old(entries, verified, pub)
    if entry is None:
        return None
    # The backups close names are read from the verified chain, and the engagement id was checked when the scope verified.
    state, why = callback.personal_state(entries, entry)
    return _CALLBACK_DETAILS[state].format(
        backups=t(close._not_excluded(entries) or ""), engagement=t(str(verified.get("engagement", ""))), why=t(why))


# The questions knight authorize callback asks on the terminal, one for each personal field, in callback.PERSONAL's order.
_PERSONAL_QUESTIONS = (
    ("confirmed_by", "Who confirmed it (the name of the person at the client who answered): "),
    ("title", "Their title at the client: "),
    ("called_by", "Who called (the name of the person who made the call): "),
    ("number", "The number called: "),
    ("published_at", "Where the client publishes that number (such as its contact page address; never the letter or its sender): "),
)
# The most a --fields-fd descriptor may hold: the five fields at their longest, each character escaped, fit well inside it.
_FIELDS_FD_BYTES = 65536


def _descriptor_number(value: str) -> int:
    """A --fields-fd value: a file descriptor, a whole number of 0 or more; argparse refuses anything else."""
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("a file descriptor is a number of 0 or more") from None
    if number < 0:
        raise argparse.ArgumentTypeError("a file descriptor is a number of 0 or more")
    return number


# What a command under `knight osint` says of a command line it does not take, repeating none of its words.
_UNTAKEN = ("it does not take one or more of the words given, which are not repeated here since one may be an API key; "
            "a key is read on a terminal or from --key-fd N")
# argparse's refusal of a missing argument, which names only the command's own arguments.
_MISSING_ARGUMENTS = "the following arguments are required: "


class _OsintParser(argparse.ArgumentParser):
    """The parser of `knight osint` and of every command under it: no refusal repeats a word the operator typed.

    argparse's own refusals quote what they refuse: a word no argument takes, a command name it does not know, an
    ambiguous option, a value of the wrong type and a value given to an option that takes none. So
    `knight osint key add --key VALUE` or `knight osint key VALUE` would print the key on standard error, where a
    terminal or a continuous integration (CI) log keeps it. Each of those reads `_UNTAKEN`; a missing argument keeps
    argparse's text, which names the command's own arguments alone.
    """

    def parse_known_args(self, args: Any = None, namespace: Any = None) -> Any:
        parsed, extras = super().parse_known_args(args, namespace)
        if extras:
            self.error(_UNTAKEN)
        return parsed, extras

    def error(self, message: str) -> NoReturn:
        super().error(message if message.startswith(_MISSING_ARGUMENTS) else _UNTAKEN)


def _personal_fields(fd: int | None) -> dict[str, Any]:
    """The phone callback's personal fields (callback.PERSONAL), never from the command line, where shell history and
    process listings would keep them: one JSON object holding exactly those keys read from file descriptor `fd`, which
    is then closed, or, with no descriptor and a terminal on standard input, asked for one by one. Refused otherwise.
    The terminal reads each answer with getpass, echo off, so the question shows and no answer is shown on the screen
    or reaches standard output, standard error or scrollback; a session recorder that logs keyboard input still keeps
    it. A terminal getpass cannot turn echo off on is refused before the first answer, since getpass would read it with
    echo on. Nothing here says a value back, so no refusal repeats one."""
    names = ", ".join(callback.PERSONAL)
    if fd is None:
        if not sys.stdin.isatty():
            raise callback.CallbackError("the phone callback's personal fields (who confirmed, their title, who called, the number and where it is "
                                         "published) never come from the command line, where shell history and process listings would keep them: "
                                         f"give them as one JSON object on --fields-fd N, holding exactly {names}, or run this command on a terminal, "
                                         "which asks for each")
        try:
            with warnings.catch_warnings():
                # getpass warns with GetPassWarning, then reads with echo on, when it cannot turn echo off.
                warnings.simplefilter("error", getpass.GetPassWarning)
                return {name: getpass.getpass(question) for name, question in _PERSONAL_QUESTIONS}
        except getpass.GetPassWarning:
            raise callback.CallbackError("this terminal cannot turn echo off, so an answer would show on the screen; nothing was recorded: "
                                         f"give the personal fields as one JSON object on --fields-fd N, holding exactly {names}") from None
        except EOFError:
            raise callback.CallbackError("the terminal closed before every personal field was given; nothing was recorded") from None
    try:
        with os.fdopen(fd, "rb", closefd=True) as fh:
            data = fh.read(_FIELDS_FD_BYTES + 1)
    except (OSError, ValueError, TypeError, OverflowError) as exc:
        # A closed descriptor, a negative one, or one past what the system can name: refused, never a traceback.
        raise callback.CallbackError(f"cannot read the personal fields from file descriptor {fd}: {getattr(exc, 'strerror', None) or exc}") from None
    if len(data) > _FIELDS_FD_BYTES:
        raise callback.CallbackError(f"the personal fields on file descriptor {fd} are longer than {_FIELDS_FD_BYTES} bytes")
    try:
        doc = onekey.value(data.decode("utf-8"))
    except onekey.FieldTwice:
        raise callback.CallbackError(f"the personal fields on file descriptor {fd} write one field twice, so one of two answers would be "
                                     "recorded and the other lost: write each once") from None
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise callback.CallbackError(f"the personal fields on file descriptor {fd} are not a JSON object") from None
    if not isinstance(doc, dict) or set(doc) != set(callback.PERSONAL):
        raise callback.CallbackError(f"the JSON object on file descriptor {fd} must hold exactly {names}")
    return doc


def _authorize_callback(args: argparse.Namespace) -> int:
    verified = scope.verify(Path(args.scope), Path(args.pub))
    if args.no_passkey and passkey.PAIR not in passkey.approval_signers(verified):
        raise callback.CallbackError("this scope does not accept the key file alone; drop --no-passkey")
    fields = _personal_fields(args.fields_fd) | {"when": args.when, "channel": args.channel, "outcome": args.outcome}
    # Every field is checked before a passkey is asked for anything.
    callback.validate(fields)
    engagement = str(verified.get("engagement", ""))
    listed = [] if args.no_passkey else passkey.approvers(verified)
    try:
        entry = callback.record(engagement, verified.get("operator"), Path(args.key), Path(args.pub), verified_scope=verified, fields=fields, passkey_signer=_signer(args) if listed else None)
    except callback.CallbackError as exc:
        # The refusal of an engagement with no key names knight evidence migrate with placeholders; this command was
        # given the scope and the key, so it names them, and the call is recorded once the key is made.
        generic = records.migrate_command(engagement)
        if generic not in str(exc):
            raise
        given = f"knight evidence migrate {engagement} --scope {shlex.quote(args.scope)} --pub {shlex.quote(args.pub)}"
        # keystore's refusal says passphrase custody makes the key "only with the operator there, never inside a run";
        # here the point is that recording the call never asks, so the key comes first.
        refusal = str(exc).replace("makes one only with the operator there, never inside a run",
                                "makes one only with the operator there: recording a call never asks for the passphrase, so make the key first")
        raise callback.CallbackError(f"{refusal.replace(generic, given)}, then record the call again with this command") from exc
    signer = entry["data"]["signer"]
    by = f"passkey {t(str(signer.get('name')))}" if signer["kind"] == passkey.WEBAUTHN else "the key file"
    said = "confirmed" if args.outcome == callback.CONFIRMED else "did not confirm"
    # Who confirmed is never printed: the personal fields are kept only sealed, and output is copied where close never reaches.
    print(f"recorded the phone callback for {t(engagement)} at audit chain entry {entry['seq']}, signed with {by}: the client {said} the signer's authority "
          f"for scope summary {entry['data']['summary_sha256'][:16]}")
    if args.outcome != callback.CONFIRMED:
        # The record with the latest signed call time decides (callback.held), so an older call is recorded and decides nothing.
        deciding = callback.held(audit.entries(engagement), verified, Path(args.pub))
        if deciding is None or deciding["seq"] == entry["seq"]:
            print("letter mode calls for this scope are refused from now on, and a run in progress stops at its next recheck")
        else:
            later = callback.statement_fields(deciding)
            yes = later.get("outcome") == callback.CONFIRMED
            print(f"this record does not decide: the phone callback recorded at audit chain entry {deciding['seq']} has a later call time ({t(later.get('when'))}) "
                  f"and {'confirmed' if yes else 'did not confirm'} the signer's authority, so letter mode calls for this scope {'still run' if yes else 'stay refused'}")
    if signer.get("counter_warning"):
        print(f"warning: {t(signer['counter_warning'])}", file=sys.stderr)
    return 0


HALTED_BY = audit.HALTED_BY


def _halt(args: argparse.Namespace) -> int:
    # A KNIGHT_HOME that is not an absolute path never stops the halt: with no anchor that can be trusted it halts in
    # ~/.knight, and says that an engagement kept in another home is not halted yet.
    fallback = paths.home_fallback()
    doc = audit.halt(args.engagement, args.reason, HALTED_BY, tell=lambda line: print(t(line), file=sys.stderr, flush=True))
    also = f" and {len(doc['containers_also_removed'])} other containers of the same calls" if doc.get("containers_also_removed") else ""
    print(f"halted {args.engagement}; killed {len(doc['containers_killed'])} running containers" + (f"; removed {len(doc['containers_swept'])} stopped leftovers{also}" if doc.get("containers_swept") or also else ""))
    incomplete = list(doc["incomplete"])
    if fallback is not None:
        incomplete.append(f"KNIGHT_HOME is not an absolute path, so this halt used {fallback}; an engagement kept in another "
                          "Knight home is not halted until KNIGHT_HOME names that home as an absolute path and knight halt runs again")
    # Containers that were killed carried this name, so it is an engagement's, whatever its chain holds.
    known = None if doc["containers_killed"] else audit.stranger(args.engagement)
    if known is not None:
        print(f"INCOMPLETE: Knight knows no engagement of the name {t(args.engagement)}: its audit chain holds nothing but halts. That name is halted, and no other. "
              + (f"If you meant another, run knight halt with its name now: {', '.join(t(name) for name in known[:20])}{f' and {len(known) - 20} more' if len(known) > 20 else ''}"
                 if known else "This Knight home holds no other engagement"), file=sys.stderr)
    if incomplete:
        # Exit 1 says Knight cannot vouch that everything stopped, or, when the halt file could not be written, that new calls are refused.
        for why in incomplete:
            print(f"INCOMPLETE: {t(why)}", file=sys.stderr)
        if doc.get("halt_file") is False:
            print("New calls are NOT refused: the halt file could not be written. Free space where Knight keeps its halt files, and see that you may read and write that folder, then run knight halt again.", file=sys.stderr)
        else:
            print("New calls are refused, but Knight cannot say everything stopped; check those daemons by hand, then run knight halt again.", file=sys.stderr)
    return 1 if incomplete or known is not None else 0


def _campaign_start(args: argparse.Namespace) -> int:
    """knight campaign start: the supervisor (campaign.Supervisor) runs turns until a stop stands. 0 once it wrote
    `loop_stopped`, or another writer's stop of the loop stands; 2 when it refused before writing anything, an entry could not be written, or an error of its own
    stopped it, and then it took no further step; 130 after an interrupt. The supervisor has written the open turn's
    end and the loop's stop by then wherever the chain could be written, so an ordinary error is one line here and
    never a traceback."""
    try:
        return campaign.Supervisor(args.engagement, Path(args.scope), Path(args.pub), list(args.rules), args.pacing, say=lambda line: print(t(line))).start()
    except campaign.CampaignError as exc:
        print(f"refuse: {t(str(exc))}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted: knight campaign start ended", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001 - the loop's stop is written; the operator gets its cause in one line
        print(f"error: knight campaign start ended on {type(exc).__name__}: {t(str(exc))}", file=sys.stderr)
        return 2


def _reconcile(args: argparse.Namespace) -> int:
    report = reconcile.reconcile(args.engagement)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for line in report["done"]:
            print(t(line))
        for line in report["left"]:
            print(f"LEFT: {t(line)}")
        if not report["done"] and not report["left"]:
            print(f"nothing to settle in {args.engagement}: no open call whose process has ended, and no orphaned container")
    # Exit 1 says something is still open or unconfirmed: a live call, a daemon that did not answer, an old start.
    return 1 if report["left"] else 0


# What `knight run --detach` refuses: each is for a call run in the foreground. knightd keeps no ledger of its own.
# knightd verifies the scope itself at each admission, so --expect-scope, which binds this command's own check, is too.
DETACH_REFUSES = (("call", "--call"), ("dry_run", "--dry-run"), ("approval", "--approval"),
                  ("allow_rootful", "--allow-rootful"), ("ledger", "--ledger"), ("expect_scope", "--expect-scope"), ("heed_pause", "--heed-pause"))
# What `knight run --detach` sends as the submission's class: interactive (P2, the operator's) or background.
DETACH_CLASSES = (("interactive", "--interactive"), ("background", "--background"))
# Where a knightd the command starts writes what it prints, in its run folder.
KNIGHTD_LOG = "knightd.log"
# How long the command waits for a knightd it started to answer.
KNIGHTD_START_SECONDS: float = 5
# How many of an engagement's waiting calls `knight status` lists.
STATUS_ROWS = 50


# The errors a knightd command refuses with (_knightd_errors), exit 2.
KNIGHTD_REFUSALS = (intake.ClientError, knightd.KnightdError, control.ControlError, queuestore.QueueError,
                    tokens.TokenError, OSError)


def _knightd_errors(func: Callable[[argparse.Namespace], int]) -> Callable[[argparse.Namespace], int]:
    """Print a knightd command's refusal as `main` prints the others, and exit 2."""

    @functools.wraps(func)
    def refused(args: argparse.Namespace) -> int:
        try:
            return func(args)
        except KNIGHTD_REFUSALS as exc:
            print(f"refuse: {t(exc)}", file=sys.stderr)
            return 2

    return refused


def _knightd_client(folder: Path | None = None) -> intake.Client:
    return intake.Client(folder or paths.home() / "run")


def _start_knightd() -> int:
    """The pid of the knightd of this Knight home, once it answers; when none holds the lock, one is started first:
    `python -P -s -m knight.knightd` in the environment `knightd.clean_env` builds, in a session of its own, reading
    /dev/null and writing to `run/knightd.log`. -P keeps the run folder it starts in off sys.path, so a module planted
    there never loads, and -s keeps the user's site folder off it."""
    client = _knightd_client(knightd.run_dir())
    pid = client.holder()
    if pid is not None:
        return pid
    folder = client.folder
    log = folder / KNIGHTD_LOG
    fd = os.open(log, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        found = os.fstat(fd)
        if not stat.S_ISREG(found.st_mode) or found.st_uid != os.geteuid():
            raise knightd.KnightdError(f"{log} is not a file this user owns")
        os.fchmod(fd, 0o600)
        started = subprocess.Popen([sys.executable, "-P", "-s", "-m", "knight.knightd"], env=knightd.clean_env(paths.home()),
                                   cwd=str(folder), stdin=subprocess.DEVNULL, stdout=fd, stderr=fd,
                                   start_new_session=True)
    finally:
        os.close(fd)
    deadline = time.monotonic() + KNIGHTD_START_SECONDS
    while True:
        try:
            pid = client.holder()
        except intake.ClientError:
            pid = None
        if pid is not None and all((folder / name).is_socket() for name in (intake.INTAKE_SOCKET, intake.CONTROL_SOCKET)):
            left = deadline - time.monotonic()
            try:
                client.ask(intake.CONTROL_SOCKET, {"verb": "status"}, seconds=max(left, intake.HUNG_SECONDS))
            except intake.Hung:
                raise intake.ClientError(f"knightd (pid {pid}) did not answer within {KNIGHTD_START_SECONDS:g} seconds "
                                         f"of its start; {log} says why, and knight halt still works") from None
            return pid
        code = started.poll()
        if code is not None and pid is None:
            raise intake.ClientError(f"knightd exited with status {code} before it answered; {log} says why")
        if time.monotonic() >= deadline:
            raise intake.ClientError(f"knightd (pid {started.pid}) did not open its sockets within "
                                     f"{KNIGHTD_START_SECONDS:g} seconds; {log} says why")
        time.sleep(intake.RETRY_SECONDS)


def _refusals(answer: dict[str, Any]) -> list[str]:
    """Each refusal in knightd's answer as one line naming its reason code."""
    found = answer.get("refused")
    lines = []
    for r in found if isinstance(found, list) else []:
        if isinstance(r, dict):
            where = f" (call {r['index']})" if type(r.get("index")) is int else ""
            lines.append(f"{t(str(r.get('reason_code')))}{where}: {t(str(r.get('reason')))}")
    return lines


def _detach_key(args: argparse.Namespace, calls: list[dict[str, Any]]) -> None:
    """Make the evidence key of the calls' one engagement before anything is sent, as a first run in the foreground
    makes it (keystore.ensure): knightd never makes a key, and admission refuses an engagement with none
    (`no_evidence_key`). Under passphrase custody ensure makes none and raises KeystoreError naming
    `knight evidence migrate`. What admission refuses by a code of its own is sent as it is: calls naming more than
    one engagement or one that is no id, a scope that does not verify read only, still needs passkey state recorded,
    or names another engagement, and an engagement that is halted or closed."""
    named = {c.get("engagement") for c in calls}
    engagement = next(iter(named)) if len(named) == 1 else None
    if not isinstance(engagement, str) or not paths.safe_id(engagement):
        return
    try:
        verified = scope.verify(Path(args.scope), Path(args.pub), read_only=True)
    except (scope.ScopeError, OSError, ValueError):
        return
    if verified.get("engagement") != engagement or audit.halted(engagement):
        return
    keystore.ensure(engagement, scope=verified)


@_knightd_errors
def _detach(args: argparse.Namespace) -> int:
    """Hand the calls file to knightd, starting it when none runs; exit 0 when it is admitted whole, 2 when refused.
    The engagement's evidence key is made first (`_detach_key`); a refusal there sends nothing."""
    given = [flag for attr, flag in DETACH_REFUSES if getattr(args, attr)]
    if given:
        raise run.RunError(f"--detach hands a calls file to knightd, and {', '.join(given)} "
                           f"{'is' if len(given) == 1 else 'are'} for knight run in the foreground")
    if not args.calls:
        raise run.RunError("--detach takes a calls file through --calls")
    if args.interactive and args.background:
        raise run.RunError("--interactive and --background ask for different classes; give one of them")
    calls = _load_calls(Path(args.calls))
    try:
        _detach_key(args, calls)
    except keystore.KeystoreError as exc:
        print(f"refuse: {t(exc)}", file=sys.stderr)
        return 2
    request: dict[str, Any] = {"verb": "submit", "scope": os.path.abspath(args.scope), "pub": os.path.abspath(args.pub),
                               "calls": calls, "workers": args.workers, "per_target": args.per_target}
    for attr, _ in DETACH_CLASSES:
        if getattr(args, attr):
            request[attr] = True
    if args.batch:
        request["batch"] = os.path.abspath(args.batch)
    pid = _start_knightd()
    client = _knightd_client()
    # The control socket answers at once whatever the intake is reading, so a silence there is a hung knightd.
    client.ask(intake.CONTROL_SOCKET, {"verb": "status"})
    answer = client.ask(intake.INTAKE_SOCKET, request, operator=True, seconds=intake.SUBMIT_SECONDS)
    refused = _refusals(answer)
    admitted = answer.get("admitted")
    if refused or not isinstance(admitted, list) or not admitted:
        print(f"knightd (pid {pid}) refused the submission whole; no call of it is queued", file=sys.stderr)
        for line in refused:
            print(f"  - {line}", file=sys.stderr)
        return 2
    run_ids = sorted({c["run_id"] for c in calls if isinstance(c.get("run_id"), str)})
    engagement = str(calls[0].get("engagement"))
    print(f"submitted {t(str(answer.get('sub_id')))} to knightd (pid {pid})")
    print(f"run ids: {', '.join(t(r) for r in run_ids)}")
    print(f"admitted {len(admitted)} calls of {len(calls)}, queued; knight status {t(engagement)} shows them")
    return 0


# The schema `knight status --json` names: a snapshot of the facts the text prints, read from files, and not an event.
STATUS_SCHEMA = "knight.status/1"
# knight status --watch: the seconds between two views when none are given, and the fewest and most it takes, whole.
WATCH_SECONDS = 2
WATCH_LEAST = 1
WATCH_MOST = 3600
# What a watch on a terminal prints before each view: the cursor to the top left, then the screen cleared.
CLEAR_SCREEN = "\x1b[H\x1b[2J"
# knight status --streamer shows each engagement as ALIAS_START and the first ALIAS_DIGITS hexadecimal digits of
# SHA-256 over ALIAS_PREFIX and the engagement id (_alias). It keeps a name off a shared screen; with no key, anyone who
# can guess an engagement id can compute its alias, so an alias hides a name from a viewer and keeps nothing secret.
ALIAS_PREFIX = b"knight-alias/1\n"
ALIAS_START = "eng-"
ALIAS_DIGITS = 8
# What status --streamer prints in place of a refusal, whose text may name an engagement.
STREAMER_REFUSAL = "knight status could not read its view; run it without --streamer to see why"
# The pause reasons status --streamer shows as they are: those Knight writes itself. Any other is one an operator chose
# (knight pause through the control socket), which may name an engagement, and is shown as STREAMER_REASON.
STREAMER_REASONS = frozenset({control.DEFAULT_REASON, commitsvc.RESTART, knightd.CHAIN_BROKEN,
                              knightd.RECONCILE_FAILED, knightd.HALTED})
STREAMER_REASON = "other"
# Whose a record status reads is, by the lock holder's pid and that process's start time: the running knightd's, a
# stale one's (knightd down, or a record another process left), or not known (the lock file cannot be read).
WHOSE_RUNNING = "running_knightd"
WHOSE_STALE = "stale"
WHOSE_NOT_KNOWN = "not_known"
# What status says after a fact whose record it cannot tie to knightd or rule out.
NOT_KNOWN_WHOSE = "not known whether the running knightd's: its lock file cannot be read"
# Why status names a running knightd whose lock /proc/locks did not show (intake.py `Client.holder`). It says running:
# only a holder writes the lock file and it is emptied under the lock, so the file proves the holder, and knight
# start, close and pause act on the same answer.
FROM_LOCK_FILE = (f"from its lock file: /proc/locks did not list its lock in {intake.PROC_LOCKS_READS} reads, and the "
                  "file names this live process with its start time")


def _knightd_state(store: queuestore.SqliteQueue | None) -> dict[str, Any]:
    """What `knight status` says of knightd, from files alone: `running` with the pid in the lock file a process holds
    and the last epoch queue.db recorded (None before any), `down`, or `not_checked` with the reason the lock file
    cannot be read. A running knightd's reason is None, or FROM_LOCK_FILE when its lock was not in /proc/locks and
    the lock file named it. It asks no socket, so it cannot tell a knightd that answers from one that hangs."""
    client = _knightd_client()
    try:
        pid = client.holder()
    except intake.ClientError as exc:
        return {"state": "not_checked", "pid": None, "epoch": None, "reason": str(exc)}
    if pid is None:
        return {"state": "down", "pid": None, "epoch": None, "reason": None}
    epoch = store.epoch() if store is not None else 0
    return {"state": "running", "pid": pid, "epoch": epoch or None, "reason": FROM_LOCK_FILE if client.from_file else None}


def _knightd_text(state: dict[str, Any]) -> str:
    if state["state"] == "not_checked":
        return f"not checked: {state['reason']}"
    if state["state"] == "down":
        return "down"
    shown = f"running, pid {state['pid']}, epoch {state['epoch']}" if state["epoch"] else f"running, pid {state['pid']}"
    return f"{shown} ({state['reason']})" if state["reason"] else shown


def _whose(record: dict[str, Any]) -> str:
    """Whose `record` is: the running knightd's only when its pid is the lock holder's and its start time is that
    process's (knightd.process_started); stale with knightd down or for any other record; not known when the lock file
    cannot be read (intake.ClientError)."""
    try:
        holder = _knightd_client().holder()
    except intake.ClientError:
        return WHOSE_NOT_KNOWN
    started = knightd.process_started(holder) if holder is not None else None
    if started is None or record["pid"] != holder or record["started"] != started:
        return WHOSE_STALE
    return WHOSE_RUNNING


def _flagged(folder: Path | None = None) -> list[str]:
    """The engagements a pause flag names, or a lane flag when `folder` is the lane folder."""
    folder = folder or control.pause_folder()
    if not folder.is_dir():
        return []
    names = (e.name[: -len(control.SUFFIX)] for e in folder.iterdir()
             if e.name.endswith(control.SUFFIX) and not e.name.startswith("."))
    return [n for n in names if paths.safe_id(n)]


def _pause_state(engagement: str) -> dict[str, Any]:
    """The engagement's pause flag: `paused` with its reason, `no_flag`, or `flag_unreadable`, which holds the
    engagement as a pause does. A hold knightd keeps only in memory (pump.py) is named in run/knightd.log."""
    try:
        flag = control.read_pause(engagement)
    except control.ControlError:
        return {"state": "flag_unreadable", "reason": None}
    if flag is not None:
        return {"state": "paused", "reason": flag["reason"]}
    return {"state": "no_flag", "reason": None}


def _pause_text(pause: dict[str, Any]) -> str:
    if pause["state"] == "flag_unreadable":
        return "paused (its flag cannot be read; knight continue clears it)"
    if pause["state"] == "paused":
        return f"paused ({pause['reason']})"
    return "no pause flag"


def _lane_state(engagement: str) -> dict[str, Any] | None:
    """The lanes a decoy stopped in the engagement, held until knight continue, from its lane flag, sorted; None when
    none. A lane flag that cannot be read holds every lane, and `held` is then None."""
    try:
        lanes = control.read_lanes(engagement)
    except control.ControlError:
        return {"held": None, "readable": False, "reason": control.DECOY_STOP}
    if not lanes:
        return None
    return {"held": sorted(lanes), "readable": True, "reason": control.DECOY_STOP}


def _lane_text(lanes: dict[str, Any]) -> str:
    if not lanes["readable"]:
        return f"every lane held ({lanes['reason']}): its lane flag cannot be read; knight continue clears it"
    return "lanes held: " + ", ".join(f"{lane} ({lanes['reason']})" for lane in lanes["held"])


# The event kinds of a brokered lookup knight status counts, in the order it prints them (osint.py emits them).
BROKER_EVENTS = ("key_opened", "broker_refused", "broker_report_lost", "key_budget_spent")


def _broker_state(engagement: str) -> str | None:
    """How many events of each BROKER_EVENTS kind the engagement's event log holds, in its file and its one rotated
    copy, or None when it holds none. Each file is opened without following a link and read only when it is a
    regular file of this user's, at most eventlog.MAX_FILE_BYTES and one event more; a line that does not validate
    against the event schema (events.validate) is not counted. The log rotates and no signature covers it, so the
    line says the counts are what it still keeps."""
    folder = paths.home() / eventlog.FOLDER / eventlog.ENGAGEMENTS / engagement
    counts = dict.fromkeys(BROKER_EVENTS, 0)
    for name in (eventlog.ENGAGEMENT_FILE + eventlog.ROTATED, eventlog.ENGAGEMENT_FILE):
        try:
            fd = os.open(folder / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError:
            continue
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                continue
            with os.fdopen(fd, "rb", closefd=False) as fh:
                text = fh.read(eventlog.MAX_FILE_BYTES + events.MAX_BYTES)
        except OSError:
            continue
        finally:
            os.close(fd)
        for line in text.splitlines():
            if len(line) >= events.MAX_BYTES:
                continue
            try:
                event = json.loads(line)
                events.validate(event)
            except (ValueError, RecursionError, events.EventError):
                continue
            if event["kind"] in counts and event["engagement"] == engagement:
                counts[event["kind"]] += 1
    if not any(counts.values()):
        return None
    return "broker events the event log still keeps: " + ", ".join(f"{kind} {n}" for kind, n in counts.items())


def _in_flight(engagement: str, rows: list[queuestore.Row], found: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One fact for each of `rows` of `engagement` that has an in-flight record (observe.py), in the rows' order.
    knight status passes every unfinished row, the ones past STATUS_ROWS included.

    A record counts as the running knightd's only when its pid is the lock holder's and its start time is that
    process's (knightd.process_started); the fact then holds the checked label or stage and its age in whole seconds
    by observe.clock. When the lock file cannot be read (intake.ClientError) no record can be tied to knightd or ruled
    out, so each holds its label or stage and age and is not known. Any other record, and every record with knightd
    down, is stale, with no label, stage or age: a dead knightd, or a later process given its pid, left it. A record
    under another engagement is passed over. Only the call id, the checked label, stage and times are taken, never a
    target or an argument.
    """
    records = {r["call_id"]: r for r in found if r["engagement"] == engagement}
    listed = [(row.call_id, records[row.call_id]) for row in rows if row.call_id in records]
    if not listed:
        return []
    unknown = False
    try:
        holder = _knightd_client().holder()
    except intake.ClientError:
        holder, unknown = None, True
    started = knightd.process_started(holder) if holder is not None else None
    flights = []
    for call_id, record in listed:
        if unknown:
            whose = WHOSE_NOT_KNOWN
        elif started is None or record["pid"] != holder or record["started"] != started:
            whose = WHOSE_STALE
        else:
            whose = WHOSE_RUNNING
        shown = whose != WHOSE_STALE
        flights.append({"call_id": call_id, "whose": whose, "label": record["label"] if shown else None,
                        "stage": record["stage"] if shown else None,
                        "age_seconds": _age(record["since"]) if shown else None})
    return flights


def _in_flight_text(flight: dict[str, Any]) -> str:
    """The line under an engagement's table for one in-flight fact: the call id cut to 8 characters, the command or,
    when no command is in flight, the stage, and how long, or that the record is stale."""
    short = flight["call_id"][:8]
    if flight["whose"] == WHOSE_STALE:
        return "    " + t(f"{short} in flight record is not the running knightd's (stale)")
    what = f"in flight: {flight['label']}" if flight["label"] is not None else f"stage: {flight['stage']}"
    line = f"{short} {what}, {_shown(flight['age_seconds'])}"
    return "    " + t(f"{line} ({NOT_KNOWN_WHOSE})" if flight["whose"] == WHOSE_NOT_KNOWN else line)


def _age(since: float) -> int:
    """How long ago `since` was by observe.clock, in whole seconds rounded down; a time ahead of the clock is 0."""
    return max(0, int(observe.clock() - since))


def _shown(age: int) -> str:
    """An age in whole seconds under a minute and minutes and seconds above."""
    return f"{age}s" if age < 60 else f"{age // 60}m{age % 60}s"


def _heartbeat_state() -> dict[str, Any] | None:
    """knightd's heartbeat (observe.read_heartbeat), or None when there is none or it fails a check. It is the running
    knightd's only when its pid is the lock holder's and its start time is that process's, as the pump's record is;
    its age then says how long ago the loop last made a healthy pass. Any other heartbeat, and every one with knightd
    down, is stale, with no age. When the lock file cannot be read it has its age and is not known."""
    record = observe.read_heartbeat()
    if record is None:
        return None
    whose = _whose(record)
    return {"whose": whose, "age_seconds": None if whose == WHOSE_STALE else _age(record["time"])}


def _heartbeat_text(beat: dict[str, Any]) -> str:
    if beat["whose"] == WHOSE_STALE:
        return "heartbeat: stale record"
    line = f"heartbeat: {_shown(beat['age_seconds'])} ago"
    return f"{line} ({NOT_KNOWN_WHOSE})" if beat["whose"] == WHOSE_NOT_KNOWN else line


def _pump_state() -> dict[str, Any] | None:
    """The pump's record of a stop (observe.read_pump), or None when there is none or it fails a check. The record is
    the running knightd's only when its pid is the lock holder's and its start time is that process's, as an in-flight
    record is; it then names the reason and the pid of the knightd that must be restarted. Any other record, and every
    record with knightd down, is stale, with no reason. When the lock file cannot be read it names the reason and is
    not known. Only the checked reason and pid are taken."""
    record = observe.read_pump()
    if record is None:
        return None
    whose = _whose(record)
    return {"whose": whose, "reason": None if whose == WHOSE_STALE else record["reason"],
            "pid": record["pid"] if whose == WHOSE_RUNNING else None}


def _pump_text(pump: dict[str, Any]) -> str:
    if pump["whose"] == WHOSE_STALE:
        return "pump: a stopped pump record is not the running knightd's (stale)"
    if pump["whose"] == WHOSE_NOT_KNOWN:
        return f"pump: stopped ({pump['reason']}) ({NOT_KNOWN_WHOSE})"
    # One literal, so the words docs/engineering/known-gaps.md quotes are found as knight status prints them.
    restart = "takes up no more submissions until it is restarted"
    return f"pump: stopped ({pump['reason']}); knightd (pid {pump['pid']}) {restart}"


def _switch_state() -> dict[str, Any]:
    """The dead man's switch's state and where it was read. While a knightd runs it is that knightd's own record
    (deadman.read_state), since knightd reads alerts.toml only at start: taken only when the record's pid is the lock
    holder's and its start time is that process's, and otherwise not known (`state` None, `why` record_unreadable).
    With knightd down, or a lock file that cannot be read, it is what alerts.toml gives now, and `why` says which.
    Never the address."""
    try:
        holder = _knightd_client().holder()
    except intake.ClientError:
        return {"source": deadman.FILE, "state": deadman.load()[1], "why": "lock_file_unreadable"}
    if holder is None:
        return {"source": deadman.FILE, "state": deadman.load()[1], "why": "knightd_down"}
    record = deadman.read_state()
    if (record is None or record["pid"] != holder or record["started"] is None
            or record["started"] != knightd.process_started(holder)):
        return {"source": "knightd", "state": None, "why": "record_unreadable"}
    return {"source": "knightd", "state": str(record["state"]), "why": None}


def _switch_text(switch: dict[str, Any]) -> str:
    now = f"from {deadman.FILE} now: {switch['state']} (knightd reads {deadman.FILE} only when it starts)"
    if switch["why"] == "lock_file_unreadable":
        return "not known: knightd's lock file cannot be read; " + now
    if switch["why"] == "knightd_down":
        return "knightd is down; " + now
    if switch["why"] == "record_unreadable":
        return "not known: the running knightd's record of it cannot be read"
    return str(switch["state"])


def _alias(engagement: str) -> str:
    """The name knight status --streamer shows for `engagement`: the same on every run, with no file to keep."""
    digest = hashlib.sha256(ALIAS_PREFIX + engagement.encode("utf-8")).hexdigest()
    return ALIAS_START + digest[:ALIAS_DIGITS]


def _streamed(view: dict[str, Any]) -> dict[str, Any]:
    """`view` (_status_view) with each engagement id replaced by its alias (_alias) and the engagements in the order
    of their aliases, so their order names none of them, and each pause reason outside STREAMER_REASONS replaced by
    STREAMER_REASON, since an operator's reason may name an engagement. Call ids are left as they are; no other field
    of the view holds an engagement id."""
    engagements = [{**entry, "engagement": _alias(entry["engagement"]), "pause": _streamed_pause(entry["pause"])}
                   for entry in view["engagements"]]
    return {**view, "engagements": sorted(engagements, key=lambda entry: entry["engagement"])}


def _streamed_pause(pause: dict[str, Any]) -> dict[str, Any]:
    if pause["reason"] is None or pause["reason"] in STREAMER_REASONS:
        return pause
    return {**pause, "reason": STREAMER_REASON}


def _status_view(args: argparse.Namespace) -> dict[str, Any]:
    """What knight status knows, as one object of schema STATUS_SCHEMA: knightd's state (_knightd_state), the pump's
    stop (_pump_state) and the heartbeat (_heartbeat_state), each None when there is none, the dead man's switch
    (_switch_state), whether queue.db exists, and each engagement's pause, held lanes, its brokered lookups' events when its event log holds any (_broker_state), counts by state, first
    STATUS_ROWS unfinished calls with how many more, and the in-flight record of every unfinished call, listed or not.
    All of it is read from queue.db read only, the lock file, the pause and lane flags and the records in the run
    folder; it opens no socket, so it works, and says the same, with knightd down. A call holds its id, rank, lane,
    tool, state and wait reason, never its document. With --streamer each engagement id is its alias (_streamed)."""
    if args.engagement is not None:
        control.pause_path(args.engagement)
    path = queuestore.queue_path()
    store = queuestore.SqliteQueue(path) if path.exists() else None
    try:
        # Read once, so each engagement's facts come from the same files; a file observe.read refuses is passed over.
        found = observe.read().records if store is not None else []
        view: dict[str, Any] = {"schema": STATUS_SCHEMA, "knightd": _knightd_state(store), "pump": _pump_state(),
                                "heartbeat": _heartbeat_state(), "deadman": _switch_state(), "queue": store is not None}
        if args.engagement is not None:
            names = [args.engagement]
        else:
            names = sorted({*(store.unfinished_engagements() if store else []), *_flagged(),
                            *_flagged(paths.home() / control.LANE_FOLDER)})
        engagements = []
        for name in names:
            entry: dict[str, Any] = {"engagement": name, "pause": _pause_state(name), "lanes": _lane_state(name), "broker": _broker_state(name),
                                     "counts": None, "calls": [], "more_calls": 0, "in_flight": []}
            if store is not None:
                entry["counts"] = store.counts(name)
                rows = store.rows(name, queuestore.UNFINISHED)
                entry["calls"] = [{"call_id": row.call_id, "rank": row.rank, "lane": row.lane, "tool": row.tool,
                                   "state": row.state, "wait": row.wait_reason} for row in rows[:STATUS_ROWS]]
                entry["more_calls"] = max(0, len(rows) - STATUS_ROWS)
                # Every unfinished row's record, so a stuck call past the rows listed is still named.
                entry["in_flight"] = _in_flight(name, rows, found)
            engagements.append(entry)
        view["engagements"] = engagements
    finally:
        if store is not None:
            store.close()
    return _streamed(view) if args.streamer else view


def _status_text(view: dict[str, Any]) -> str:
    """The lines knight status prints for `view` (_status_view): knightd's state, a line when its pump stopped, one
    for its heartbeat, the dead man's switch's, then each engagement's pause, held lanes, counts by state and listed
    calls, and under them the command or stage each unfinished call has in flight and for how long. Every value from a
    file passes through `t` (output.terminal)."""
    lines = [f"knightd: {t(_knightd_text(view['knightd']))}"]
    # A knightd whose pump stopped still holds its lock, so the line beside it says it takes up nothing more.
    if view["pump"] is not None:
        lines.append(t(_pump_text(view["pump"])))
    # How long ago knightd's loop last made a healthy pass; a wedged loop's heartbeat grows old.
    if view["heartbeat"] is not None:
        lines.append(t(_heartbeat_text(view["heartbeat"])))
    # knightd's own state while it runs, alerts.toml's with it down; never the address.
    lines.append(f"dead man's switch: {t(_switch_text(view['deadman']))}")
    if not view["queue"]:
        lines.append("no queue yet: nothing has been submitted to knightd on this Knight home")
    elif not view["engagements"]:
        lines.append("no engagement has a call waiting or a pause")
    for entry in view["engagements"]:
        lines.append(f"{t(entry['engagement'])}: {t(_pause_text(entry['pause']))}")
        if entry["lanes"] is not None:
            lines.append(f"  {t(_lane_text(entry['lanes']))}")
        if entry["broker"] is not None:
            lines.append(f"  {t(entry['broker'])}")
        counts = entry["counts"]
        if counts is None:
            continue
        # queue.db's order of states, whatever order the view's keys came in.
        order = [s for s in queuestore.STATES if s in counts] + [s for s in counts if s not in queuestore.STATES]
        lines.append("  " + ", ".join(f"{counts[state]} {t(state)}" for state in order))
        if entry["calls"] or entry["more_calls"]:
            lines.append(f"  {'call':<8}  {'rank':>5}  {'lane':<8}  {'tool':<12}  {'state':<8}  wait")
        for call in entry["calls"]:
            rank = "-" if call["rank"] is None else str(call["rank"])
            lines.append(f"  {t(call['call_id'][:8]):<8}  {t(rank):>5}  {t(call['lane']):<8}  {t(call['tool']):<12}  "
                         f"{t(call['state']):<8}  {t(call['wait'] or '-')}")
        if entry["more_calls"]:
            lines.append(f"  and {entry['more_calls']} more waiting calls")
        lines.extend(_in_flight_text(flight) for flight in entry["in_flight"])
    return "".join(line + "\n" for line in lines)


def _status_shown(view: dict[str, Any], as_json: bool) -> str:
    """`view` as status prints it: its text (_status_text), or one JSON object on one line, ASCII with sorted keys."""
    return json.dumps(view, sort_keys=True, allow_nan=False) + "\n" if as_json else _status_text(view)


def _watch_seconds(value: str) -> int:
    """The interval --watch names: whole seconds written in plain digits, from WATCH_LEAST to WATCH_MOST."""
    if not (value.isascii() and value.isdigit() and WATCH_LEAST <= int(value) <= WATCH_MOST):
        raise argparse.ArgumentTypeError(f"a whole number of seconds from {WATCH_LEAST} to {WATCH_MOST}")
    return int(value)


@_knightd_errors
def _status(args: argparse.Namespace) -> int:
    """knight status: the view (_status_view) printed as text (_status_text), or with --json as one JSON object on
    one line, ASCII with its keys sorted, holding the same facts; with --watch, again every interval (_status_watch).
    With --streamer a refusal, whose text may name an engagement or a path holding one, is STREAMER_REFUSAL."""
    try:
        if args.watch is not None:
            return _status_watch(args)
        print(_status_shown(_status_view(args), args.json), end="")
        return 0
    except KNIGHTD_REFUSALS:
        if not args.streamer:
            raise
        print(f"refuse: {STREAMER_REFUSAL}", file=sys.stderr)
        return 2


def _status_watch(args: argparse.Namespace, sleep: Callable[[float], None] = time.sleep) -> int:
    """knight status --watch: read the view and print it, then `sleep` the interval, until Ctrl+C, or the signals
    `main` turns into it, ends the watch with exit 0. Each view is read from files as status reads it, so the watch
    asks no socket and writes nothing. On a terminal each view starts with CLEAR_SCREEN, so the view is drawn again in
    place; without one, as when piped to a file, the views follow each other with a blank line between them. With
    --json each view is one JSON object on a line of its own and the screen is never cleared.

    A view that is refused (KNIGHTD_REFUSALS), as while knightd is still creating queue.db, does not end the watch:
    its `refuse:` line, STREAMER_REFUSAL under --streamer, is printed in the view's place, on standard error with
    --json so standard output keeps one object per line, and the next view is read at the next interval. An engagement
    status cannot name is refused before the first view. A reader that has gone, as `head` at the other end of a pipe,
    ends the watch quietly with exit 0, with standard output pointed at the null device so nothing more is written."""
    if args.engagement is not None:
        control.pause_path(args.engagement)
    return _redraw(lambda: _status_shown(_status_view(args), args.json), KNIGHTD_REFUSALS, STREAMER_REFUSAL if args.streamer else None, args.watch, args.json, sleep)


def _redraw(draw: Callable[[], str], again: tuple[type[BaseException], ...], hidden: str | None, seconds: float, as_json: bool, sleep: Callable[[float], None]) -> int:
    """Print what `draw` gives, then `sleep` for `seconds`, until Ctrl+C: the one loop behind knight status --watch and
    knight campaign watch. A refusal in `again` does not end it: its `refuse:` line, with the text `hidden` in place of
    its own when one is given, is printed where the view would be. Any other error ends the watch and is the caller's."""
    clear = not as_json and sys.stdout.isatty()
    first = True
    try:
        while True:
            try:
                shown = draw()
            except again as exc:
                refused = f"refuse: {t(exc) if hidden is None else hidden}\n"
                if as_json:
                    print(refused, end="", file=sys.stderr, flush=True)
                    shown = ""
                else:
                    shown = refused
            if clear:
                shown = CLEAR_SCREEN + shown
            elif not first and not as_json:
                shown = "\n" + shown
            # Flushed at once, so a reader at the other end of a pipe gets each view as it is drawn.
            try:
                print(shown, end="", flush=True)
            except BrokenPipeError:
                _quiet_stdout()
                return 0
            first = False
            sleep(seconds)
    except KeyboardInterrupt:
        return 0


def _window() -> tuple[int, int] | None:
    """The terminal's columns and lines, asked anew for each view so a window made smaller is seen, or None when standard
    output is none. The terminal itself is asked and never the shell's `COLUMNS` and `LINES`, which may be another
    window's; one that gives no size, or 0, is taken for screen.SIZE."""
    if not sys.stdout.isatty():
        return None
    try:
        columns, lines = os.get_terminal_size(sys.stdout.fileno())
    except (OSError, ValueError, AttributeError):
        columns, lines = 0, 0
    return (columns, lines) if columns > 0 and lines > 0 else screen.SIZE


# What campaign watch --streamer prints in place of a refusal, whose text may name an engagement, a target or a path.
SCREEN_REFUSAL = "knight campaign watch could not read its view; run it without --streamer to see why"


def _campaign_watch(args: argparse.Namespace, sleep: Callable[[float], None] = time.sleep) -> int:
    """knight campaign watch: the live run screen (screen.view), read from the engagement's verified chain and drawn
    again every --every seconds, or once with --once. It opens the chain, the halt marks and, when they are given, the
    scope and the operator's public key, writes nothing, starts nothing and asks no socket, daemon or model.

    The scope and the key are read once, before the first view, and the scope read only (scope.verify). Each view reads
    the whole chain again and verifies it, which grows with the chain, so the wait after a view is never shorter than the
    view took: the screen takes half of one core at the most, and says when it waits longer than --every. A chain lock held too long prints its refusal and the next view is read as
    ever. Anything else, a chain that does not verify above all, ends the watch with exit 2, so no view is drawn from
    entries nobody vouches for. With --streamer a refusal is SCREEN_REFUSAL."""
    from datetime import UTC, datetime

    try:
        if not paths.safe_id(args.engagement):
            raise audit.AuditError(f"engagement id {args.engagement!r} cannot name a file")
        if args.scope is not None and args.pub is None:
            raise scope.ScopeError("--scope needs --pub, the operator's public key that verifies it")
        pub = Path(args.pub) if args.pub is not None else None
        if pub is not None:
            scope.public_pair(pub)  # a key that does not load is refused here; the ledger would read it as no key at all
        limits, why, sha256, verified = None, screen.NO_SCOPE, None, None
        if args.scope is not None and pub is not None:
            verified = scope.verify(Path(args.scope), pub, read_only=True)
            if verified.get("engagement") != args.engagement:
                raise scope.ScopeError(f"the scope given is for engagement {verified.get('engagement')!r}, not {args.engagement!r}")
            limits, why, sha256 = scope.loop_limits(verified), screen.NO_CAMPAIGN, decision.scope_sha256(verified)

        took = 0.0

        def draw() -> str:
            nonlocal took
            began = time.monotonic()
            entries = audit.entries(args.engagement)
            shown = screen.view(entries, engagement=args.engagement, now=datetime.now(UTC), limits=limits, limits_why=why, scope_sha256=sha256,
                                public_key=audit.judging_key(entries, args.engagement, pub, verified), halted=audit.halted(args.engagement),
                                verified_scope=verified)
            if args.streamer:
                shown = screen.streamed(shown, entries, _alias)
            took = time.monotonic() - began
            if args.json:
                return json.dumps(shown, sort_keys=True, allow_nan=False) + "\n"
            return screen.text(shown, None if args.streamer else args.engagement, took if took > args.every and not args.once else None, _window())

        if args.once:
            print(draw(), end="")
            return 0
        return _redraw(draw, (audit.LockTimeout,), SCREEN_REFUSAL if args.streamer else None, args.every, args.json, lambda seconds: sleep(max(seconds, took)))
    except (*REFUSALS, campaign.CampaignError) as exc:
        print(f"refuse: {SCREEN_REFUSAL if args.streamer else t(exc)}", file=sys.stderr)
        return 2


def _quiet_stdout() -> None:
    """Point standard output's descriptor at the null device, so a write or the flush at exit after its reader has
    gone raises nothing more. A standard output with no descriptor is left as it is."""
    try:
        target = sys.stdout.fileno()
    except (OSError, ValueError, AttributeError):
        return
    devnull = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(devnull, target)
    finally:
        os.close(devnull)


# knight sched explain and replay. Both read the engagement's chain and the scheduler journal, and explain opens
# queue.db read only to find the call's submission. Neither asks knightd, needs a token or writes a record; SQLite
# leaves a queue.db-shm and an empty queue.db-wal beside queue.db when explain opens it and they are not there yet.
# What each deferral reason and start rule means, in the words explain prints.
SCHED_WAITED = {
    decide.HELD: "its engagement was held (knight status and run/knightd.log name the hold)",
    decide.SUBMISSION_WORKERS: "its submission already ran as many calls as it has workers",
    decide.TARGET_SLOT_BUSY: "its target already ran as many calls as its per-target limit allows",
    decide.CAPACITY: "every slot was taken",
}
SCHED_RULE = {
    decide.CLASS_RANK: "its class, plan rank and enqueue order, as P1 and P2 calls go first",
    decide.SHARE: "the share of the free slots that P3 and P4 split",
}
# replay's exit status when a decision differs from its record or the call has none.
SCHED_DIFFERENT = 1


def _sched_call(call_id: str) -> str:
    if not queuestore.CALL_ID.fullmatch(call_id):
        raise schedjournal.JournalError(f"a call id is 32 lowercase hexadecimal characters, and {call_id!r} is not")
    return call_id


def _sched_entries(entries: list[dict[str, Any]], op: str | None = None) -> list[dict[str, Any]]:
    return [e for e in entries if e.get("kind") == commitsvc.SCHED and isinstance(e.get("data"), dict)
            and (op is None or e["data"].get("op") == op)]


def _sched_submission(engagement: str, call_id: str) -> str | None:
    """The submission queue.db, opened read only, puts `call_id` in; None when there is no queue or it no longer
    holds the call."""
    path = queuestore.queue_path()
    if not path.is_file():
        return None
    try:
        store = queuestore.SqliteQueue(path)
    except queuestore.QueueError:
        return None
    try:
        return next((r.sub_id for r in store.rows(engagement) if r.call_id == call_id), None)
    finally:
        store.close()


def _sched_words(data: dict[str, Any]) -> str:
    """One sched entry in plain words."""
    op = data.get("op")
    client = data.get("client")
    kind = client.get("kind") if isinstance(client, dict) else None
    if op == "admit":
        sent = data.get("submitted_by", kind)
        again = ", recorded again by knightd at a restart" if data.get("recovered") else ""
        ignored = data.get("ranks_ignored")
        unranked = (f"; the {ignored} ranks it sent were ignored, as only the operator orders calls"
                    if type(ignored) is int and ignored > 0 else "")
        return (f"admitted in submission {data.get('sub_id')} with {data.get('count')} calls, sent by "
                f"{sent}{again}{unranked}")
    if op == "defer":
        reason = data.get("reason")
        return f"waited: {SCHED_WAITED.get(reason, 'for a reason this knight does not know')} ({reason})"
    if op == "dispatch":
        why, runner_up = data.get("why"), data.get("runner_up")
        behind = (f"the next call of its engagement in line, {runner_up}, waited" if runner_up
                  else "no call of its engagement waited behind it")
        return (f"was given a slot as class {data.get('class')} by {SCHED_RULE.get(why, 'a rule this knight does not know')} "
                f"({why}); {behind}")
    if op == "pause":
        return f"the engagement was paused by {kind}: {data.get('reason')}"
    if op == "continue":
        lanes = data.get("lanes")
        return f"the engagement was taken up again by {kind}" + (f", reopening lanes {lanes}" if lanes else "")
    return f"{op}"


def _sched_explain(args: argparse.Namespace) -> int:
    """Every sched entry about the call in chain order: its submission's admit, each deferral written, each time it was
    given a slot, and each pause or continue of the engagement between the first of them and the last slot given."""
    call_id = _sched_call(args.call_id)
    entries = audit.entries(args.engagement)
    sched = _sched_entries(entries)
    about = [e for e in sched if e["data"].get("call_id") == call_id]
    sub_id = _sched_submission(args.engagement, call_id)
    admits = [e for e in sched if sub_id is not None and e["data"].get("op") == "admit"
              and e["data"].get("sub_id") == sub_id][:1]
    if not about and not admits:
        print(f"the chain of engagement {t(args.engagement)} holds no scheduler entry about call {call_id}")
        return SCHED_DIFFERENT
    first = min(e["seq"] for e in about + admits)
    started = bool(about) and about[-1]["data"].get("op") == "dispatch"
    last = about[-1]["seq"] if started else entries[-1]["seq"]
    pauses = [e for e in sched if e["data"].get("op") in commitsvc.RECORD_OPS and first < e["seq"] <= last]
    print(f"call {call_id} of engagement {t(args.engagement)}")
    if sub_id is None:
        print("queue.db no longer holds this call, so the admit entry of its submission is not shown")
    for e in sorted(admits + about + pauses, key=lambda e: e["seq"]):
        print(f"{e['seq']:>4}  {t(e['time'])}  {t(_sched_words(e['data']))}")
    return 0


def _sched_start(cls: Any, why: Any, runner_up: Any) -> str:
    return f"class {cls} by {why} with " + (f"runner-up {runner_up}" if runner_up else "no runner-up")


def _sched_replay(args: argparse.Namespace) -> int:
    """Each dispatch entry of the call against decide() run again on its rebuilt snapshot: `same` when it starts the
    call with the recorded class, rule and runner-up. Every frame is loaded and checked before any verdict is
    printed, so a missing or changed frame, or an unknown rules version, refuses the whole replay."""
    call_id = _sched_call(args.call_id)
    dispatches = [e for e in _sched_entries(audit.entries(args.engagement), "dispatch")
                  if e["data"].get("call_id") == call_id]
    if not dispatches:
        print(f"call {call_id} was never dispatched: the chain of engagement {t(args.engagement)} holds no dispatch "
              "entry for it")
        return SCHED_DIFFERENT
    loaded = []
    for e in dispatches:
        rules = e["data"].get("rules")
        if rules != decide.DECIDE_RULES:
            raise schedjournal.JournalError(f"the dispatch entry at seq {e['seq']} was decided under rules version "
                                            f"{rules!r}, and this knight replays {decide.DECIDE_RULES}")
        loaded.append((e, *schedjournal.recorded(e["data"].get("frame"))))
    differ = False
    for e, snapshot, now in loaded:
        data = e["data"]
        got = next((s for s in decide.decide(snapshot, now).starts if s.call_id == call_id), None)
        recorded = (data.get("class"), data.get("why"), data.get("runner_up"))
        line = f"{e['seq']:>4}  tick {data.get('tick')}  frame {data['frame'][:12]}: "
        if got is not None and (got.priority_class, got.why, got.runner_up) == recorded:
            print(t(line + "same"))
            continue
        differ = True
        now_gives = "no start of this call" if got is None else _sched_start(got.priority_class, got.why, got.runner_up)
        print(t(line + f"different: recorded {_sched_start(*recorded)}; decide() now gives {now_gives}"))
    return SCHED_DIFFERENT if differ else 0


@_knightd_errors
def _pause(args: argparse.Namespace) -> int:
    """Write the engagement's pause flag, which holds it whether knightd runs or not, then tell knightd when it runs."""
    engagement = args.engagement
    try:
        flag = control.read_pause(engagement)
    except control.ControlError:
        # A flag that cannot be read is written over with one that can, and stays a pause either way.
        flag = None
    if flag is None:
        flag = control.write_pause(engagement, control.DEFAULT_REASON, "operator", os.getpid())
        print(f"paused {t(engagement)}: its flag is written")
    else:
        print(f"{t(engagement)} was paused already ({t(flag['reason'])}); its flag is kept")
    client = _knightd_client()
    try:
        pid = client.holder()
        if pid is None:
            print(f"knightd is not running; the flag holds {t(engagement)}, and knightd records the pause when it starts")
            return 0
        answer = client.ask(intake.CONTROL_SOCKET, {"verb": "pause", "engagement": engagement}, operator=True)
    except intake.ClientError as exc:
        print(f"warning: knightd was not told ({t(exc)}); the flag holds {t(engagement)} once knightd reads it",
              file=sys.stderr)
        return 1
    refused = _refusals(answer)
    if refused:
        print(f"warning: knightd (pid {pid}) was not told; the flag holds {t(engagement)} once knightd reads it",
              file=sys.stderr)
        for line in refused:
            print(f"  - {line}", file=sys.stderr)
        return 1
    print(f"knightd (pid {pid}) holds {t(engagement)}: no new call of it starts, and running ones finish")
    return 0


# What a continue after a crash is signed with, as each flag and the word the command to run shows when it is missing.
CONTINUE_SIGNS = (("scope", "SCOPE"), ("pub", "PUB"), ("key", "KEY"))


def _crash_named(answer: dict[str, Any]) -> dict[str, Any] | None:
    """The crash entry (`{"seq", "hash"}`) and epoch a continue refused `passkey_required` names, or None when the
    answer is not that refusal or names neither in a form a statement can hold."""
    found = answer.get("refused")
    codes = [r.get("reason_code") for r in found if isinstance(r, dict)] if isinstance(found, list) else []
    crash, epoch = answer.get("crash_entry"), answer.get("epoch")
    if codes != ["passkey_required"] or not isinstance(crash, dict) or type(epoch) is not int:
        return None
    seq, digest = crash.get("seq"), crash.get("hash")
    if type(seq) is not int or not isinstance(digest, str):
        return None
    return {"crash_entry": {"seq": seq, "hash": digest}, "epoch": epoch}


def _signed_continue(args: argparse.Namespace, named: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Sign the continue of a crash knightd named, in front of the person, as `_resume` and `audit.resume` sign a
    resume, and send it; return knightd's answer and who signed.

    The scope is verified as a foreground command verifies it, and must name the engagement. The statement is
    `control.continue_statement` over the crash entry and epoch knightd named and the scope's operator, signed with
    the operator's signer pair as a continue document and checked against the public pair, both halves, and the request
    carries that format 2 document; when the scope lists approvers, the authenticator signs the
    same bytes. `passkey.check_document` holds the pair to the scope's signer policy here, before anything is sent,
    and the settings in force and the passkey's counter are recorded here, since knightd writes neither."""
    engagement = args.engagement
    verified = scope.verify(Path(args.scope), Path(args.pub))
    if verified.get("engagement") != engagement:
        raise audit.AuditError(f"{args.scope} is for {verified.get('engagement')!r}, not {engagement!r}")
    if args.no_passkey and passkey.PAIR not in passkey.approval_signers(verified):
        raise audit.AuditError("this scope does not accept the key file alone; drop --no-passkey")
    operator, crash = verified.get("operator"), named["crash_entry"]
    statement = control.continue_statement(engagement, operator, crash, named["epoch"], audit._now())
    # The pair's format 2 document as a continue, both halves checked against the public pair before a passkey is asked.
    document, _ = audit.sign_statement("continue", statement, Path(args.key), Path(args.pub), chain=audit.entries(engagement))
    doc: dict[str, Any] = {"signature": document}
    listed = [] if args.no_passkey else passkey.approvers(verified)
    if listed:
        doc["passkey"] = _signer(args)(statement, listed, f"continue engagement {engagement} after the crash at audit "
                                       f"chain entry {crash['seq']}, as {operator}")
    signer = passkey.check_document(doc, statement, verified, what="to continue after a crash")
    passkey.record_policy(engagement, passkey.settings(), force=signer.get("kind") == passkey.WEBAUTHN)
    warning = passkey.note_counter(signer)
    if warning:
        signer["counter_warning"] = warning
    request: dict[str, Any] = {"verb": "continue", "engagement": engagement, "presence": tokens.SIGNED,
                               "statement": statement.decode("utf-8"), "signature": document,
                               "scope": os.path.abspath(args.scope), "pub": os.path.abspath(args.pub)}
    if "passkey" in doc:
        request["passkey"] = doc["passkey"]
    return _knightd_client().ask(intake.CONTROL_SOCKET, request, operator=True), signer


@_knightd_errors
def _continue(args: argparse.Namespace) -> int:
    """Let knightd start a paused engagement's calls again, once a person at the terminal confirms it.

    After a crash knightd refuses the terminal alone (`passkey_required`), naming the crash entry and its epoch. With
    `--scope`, `--pub` and `--key` the statement naming both is then signed here (`_signed_continue`), with no second
    question; without them the refusal is printed with the command to run, and nothing changes. With `--scope` and
    `--pub` the terminal request names the signed scope and the operator's public key too: knightd counts a crash as
    answered by a signed continue only when that scope verifies with that key and the key verifies its statement, so a
    continue after an answered crash names both."""
    engagement = args.engagement
    control.pause_path(engagement)
    if not _at_a_terminal():
        print("refuse: knight continue lets queued calls start again, so it needs you at a terminal: run it where "
              "standard input and standard output are one", file=sys.stderr)
        return 2
    if not _confirm(f"Let knightd start the queued calls of {t(engagement)} again?"):
        print(f"not continued; {t(engagement)} stays paused")
        return 1
    _start_knightd()
    request: dict[str, Any] = {"verb": "continue", "engagement": engagement, "presence": tokens.TERMINAL}
    if args.scope and args.pub:
        # The signed scope and the operator's public key, by which knightd reads whether a signed continue already
        # answered the crash: it takes the key only once the scope verifies with it.
        request.update({"scope": os.path.abspath(args.scope), "pub": os.path.abspath(args.pub)})
    answer = _knightd_client().ask(intake.CONTROL_SOCKET, request, operator=True)
    named = _crash_named(answer)
    signer: dict[str, Any] | None = None
    if named is not None and all(getattr(args, attr) for attr, _ in CONTINUE_SIGNS):
        answer, signer = _signed_continue(args, named)
    refused = _refusals(answer)
    if refused:
        print(f"refuse: {t(engagement)} stays paused", file=sys.stderr)
        for line in refused:
            print(f"  - {line}", file=sys.stderr)
        if named is not None and signer is None:
            crash = named["crash_entry"]
            words = " ".join(f"--{attr} {shlex.quote(getattr(args, attr)) if getattr(args, attr) else word}"
                             for attr, word in CONTINUE_SIGNS)
            print(f"knightd (epoch {named['epoch']}) asks for a continue signed over crash entry {crash['seq']}, hash "
                  f"{t(crash['hash'])}, with the operator's key, and with a passkey when the scope lists approvers. "
                  f"Run:\n  {t(f'knight continue {shlex.quote(engagement)} {words}')}", file=sys.stderr)
        return 2
    print(f"continued {t(engagement)}: knightd starts its queued calls again")
    if named is not None and signer is not None:
        by = f"passkey {t(str(signer.get('name')))}" if signer.get("kind") == passkey.WEBAUTHN else "the key file"
        print(f"the continue after the crash at audit chain entry {named['crash_entry']['seq']} is signed with {by}")
        if signer.get("counter_warning"):
            print(f"warning: {t(signer['counter_warning'])}", file=sys.stderr)
    if answer.get("lanes"):
        print(f"reopened the lanes a decoy stopped: {t(', '.join(str(lane) for lane in answer['lanes']))}")
    return 0


def _resume(args: argparse.Namespace) -> int:
    verified = scope.verify(Path(args.scope), Path(args.pub))
    if verified.get("engagement") != args.engagement:
        raise audit.AuditError(f"{args.scope} is for {verified.get('engagement')!r}, not {args.engagement!r}")
    if args.no_passkey and passkey.PAIR not in passkey.approval_signers(verified):
        raise audit.AuditError("this scope does not accept the key file alone; drop --no-passkey")
    listed = [] if args.no_passkey else passkey.approvers(verified)
    entry = audit.resume(args.engagement, verified.get("operator"), Path(args.key), Path(args.pub), verified_scope=verified, passkey_signer=_signer(args) if listed else None)
    lifted, signer = entry["data"]["halt_entry"], entry["data"]["signer"]
    where = (f"lifted the halt at audit chain entry {lifted['seq']}" if lifted
             else "removed the halt file of a halt its audit chain had lifted already")
    by = f"passkey {t(str(signer.get('name')))}" if signer["kind"] == passkey.WEBAUTHN else "the key file"
    # A halt waits for no lock, so one may have landed beside the resume, and it stands (audit._lift_file).
    still = audit.halted(args.engagement)
    print(f"{'not resumed' if still else 'resumed'} {args.engagement}: {where}, signed with {by}")
    if signer.get("counter_warning"):
        print(f"warning: {t(signer['counter_warning'])}", file=sys.stderr)
    if still:
        print(f"{t(args.engagement)} is still halted: a newer halt landed while this resume was written, and it stands; run knight "
              "resume again once that knight halt has returned", file=sys.stderr)
        return 1
    return 0


def _audit_acknowledge(args: argparse.Namespace) -> int:
    verified = scope.verify(Path(args.scope), Path(args.pub))
    if verified.get("engagement") != args.engagement:
        raise audit.AuditError(f"{args.scope} is for {verified.get('engagement')!r}, not {args.engagement!r}")
    if args.no_passkey and passkey.PAIR not in passkey.approval_signers(verified):
        raise audit.AuditError("this scope does not accept the key file alone; drop --no-passkey")
    listed = [] if args.no_passkey else passkey.approvers(verified)
    entry = audit.acknowledge(args.engagement, args.run_id, verified.get("operator"), Path(args.key), Path(args.pub), verified_scope=verified, passkey_signer=_signer(args) if listed else None)
    pause, signer = entry["data"]["pause_entry"], entry["data"]["signer"]
    by = f"passkey {t(str(signer.get('name')))}" if signer["kind"] == passkey.WEBAUTHN else "the key file"
    print(f"acknowledged the pause of run {args.run_id} at audit chain entry {pause['seq']}, signed with {by}; its calls may run again")
    if signer.get("counter_warning"):
        print(f"warning: {t(signer['counter_warning'])}", file=sys.stderr)
    return 0


def _audit_repair(args: argparse.Namespace) -> int:
    verified = scope.verify(Path(args.scope), Path(args.pub))
    if verified.get("engagement") != args.engagement:
        raise audit.AuditError(f"{args.scope} is for {verified.get('engagement')!r}, not {args.engagement!r}")
    if args.no_passkey and passkey.PAIR not in passkey.approval_signers(verified):
        raise audit.AuditError("this scope does not accept the key file alone; drop --no-passkey")
    listed = [] if args.no_passkey else passkey.approvers(verified)
    entry = audit.repair(args.engagement, verified.get("operator"), Path(args.key), Path(args.pub), verified_scope=verified, passkey_signer=_signer(args) if listed else None)
    data, signer = entry["data"], entry["data"]["signer"]
    by = f"passkey {t(str(signer.get('name')))}" if signer["kind"] == passkey.WEBAUTHN else "the key file"
    print(f"cut the torn tail of the audit chain of {args.engagement} after entry {data['head']['seq']}: {data['length']} bytes, signed with {by}; recorded as entry {entry['seq']}")
    if signer.get("counter_warning"):
        print(f"warning: {t(signer['counter_warning'])}", file=sys.stderr)
    return 0


def _audit_verify(args: argparse.Namespace) -> int:
    path = audit.chain_path(args.engagement)
    # As every writer looks: a chain they all refuse is never called intact, and a pipe in its place is never waited on.
    audit.refuse_stand_in(args.engagement)
    if not path.exists():
        raise audit.AuditError(f"no audit chain for {args.engagement!r}")
    # Read once, so the count and what follows the close describe the same chain.
    entries = audit.verified_entries(path.read_text(encoding="utf-8"), args.engagement)
    print(f"chain intact: {len(entries)} entries")
    # What follows the close, if the chain has one: named, never refused, and the exit code stays 0 (X-seal-after-close).
    # A kind is whatever the chain holds, which its hashes do not vouch for, so each line goes through the terminal filter.
    for line in audit.after_close_lines(entries):
        print(t(line))
    return 0


def _audit_show(args: argparse.Namespace) -> int:
    whole, torn = audit.whole_lines(audit.read_text(args.engagement, errors="replace") or "")
    for e in [json.loads(line) for line in whole.splitlines() if line.strip()]:
        d = e["data"]
        if e["kind"] == "call":
            what = f"{d.get('status', '')} {d.get('tool', '')} {_about(d, '')}".strip()
        elif e["kind"] == decision.PLAN:
            what = f"{d.get('sha256')} selected {d.get('selected')}"
        elif e["kind"] == decision.CLAIM:
            cd = next(decision.claims([e]))["data"]
            what = f"{str(cd.get('plan_sha256'))[:12]} rank {cd.get('rank')} run {cd.get('run_id')}"
        elif e["kind"] == audit.CALL_STARTED:
            daemon = d.get("daemon") if isinstance(d.get("daemon"), dict) else {}
            what = f"{d.get('lane')}/{d.get('tool')} run {d.get('run_id')} on {daemon.get('name')}"
            # A commit entry holds the call's claim and its approval spend: shown through the same views.
            for c in decision.claims([e]):
                what += f"; claims {str(c['data'].get('plan_sha256'))[:12]} rank {c['data'].get('rank')}"
            for spend in approval.spends([e]):
                what += f"; spends approval nonce {spend['data'].get('nonce')}"
        else:
            what = d.get("reason") or d.get("nonce") or d.get("operator", "")
        print(f"{e['seq']:>4}  {e['time']}  {t(e['kind']):<15} {t(what)}")
        for reason in d.get("reasons") or []:
            print(f"{'':>6}- {t(reason)}")
    if torn:
        # A write that never finished: shown as what it is, never parsed. Only a signed repair cuts it.
        n = len(whole.splitlines()) + 1
        print(f"the chain's last line, line {n}, is cut short: {len(torn.encode('utf-8', 'replace'))} bytes with no newline; the chain takes no new entry until knight audit repair cuts it under a signed statement", file=sys.stderr)
        return 1
    return 0


def _verified_chain(engagement: str) -> list[dict]:
    text = audit.read_text(engagement)
    if text is None:
        raise audit.AuditError(f"no audit chain for {engagement!r}")
    return audit.verified_entries(text, engagement)


def _plan_ref(d: dict) -> str:
    ref = d.get("plan")
    return f"plan {t(str(ref.get('sha256'))[:12])} rank {t(ref.get('rank'))}" if isinstance(ref, dict) else "off-plan"


def _passed_over_line(row: dict[str, Any]) -> str:
    """The line for one target of a plan's `passed_over` list (decision.passed_over)."""
    ports = row["ports"]
    return f"  no rule took {t(row['target'])} port{'' if len(ports) == 1 else 's'} {','.join(t(p) for p in ports)}: {decision.PASSED_OVER_WORDS}"


def _audit_decisions(args: argparse.Namespace) -> int:
    entries = _verified_chain(args.engagement)
    plans = [e for e in entries if e["kind"] == decision.PLAN]
    # Every outcome per (plan record, rank), oldest first: a claim, then its call's status.
    outcomes: dict[tuple, list[str]] = {}
    newest: dict[str, int] = {}
    for e in entries:
        d = e["data"]
        if e["kind"] == decision.PLAN:
            newest[d.get("sha256")] = e["seq"]
        # A claim reads alike whether a plan_claim entry or a call start holds it (decision.claims).
        for c in decision.claims([e]):
            cd = c["data"]
            outcomes.setdefault((cd.get("plan_entry"), cd.get("rank")), []).append(f"claimed by run {cd.get('run_id')} (entry {c['seq']})")
        if e["kind"] == "call" and isinstance(d.get("plan"), dict):
            # A call refused before or at its claim names no plan record; it belongs to the newest one of its hash.
            entry = d["plan"].get("entry", newest.get(d["plan"].get("sha256")))
            key = (entry, d["plan"].get("rank"))
            cut = failure.partial(d.get("partial"))
            outcomes.setdefault(key, []).append(f"{cut or d.get('status')} in run {d.get('run_id')} (entry {e['seq']})")

    def of(e: dict, c: dict) -> list[str]:
        return outcomes.get((e["seq"], c.get("rank"))) or ["not run"]

    if args.json:
        print(json.dumps([{**e, "outcomes": {str(c.get("rank")): of(e, c) for c in e["data"].get("candidates") or [] if isinstance(c, dict)}} for e in plans], indent=2, sort_keys=True))
        return 0 if plans else 1
    if not plans:
        print("no decision records: no plan has been recorded for this engagement")
        return 1
    for e in plans:
        d = e["data"]
        head = d["chain_head"].get("seq") if isinstance(d.get("chain_head"), dict) else "none"
        print(f"entry {e['seq']}  {t(e['time'])}  plan {t(d.get('sha256'))}")
        print(f"  rules {t(d.get('rules'))}  advisor {t(d.get('advisor'))}  built from chain entry {t(head)}  policy {t(str(d.get('policy_sha256'))[:12])}  selected {t(d.get('selected'))}")
        for c in d.get("candidates") or []:
            if isinstance(c, dict):
                origin = "  advisor" if c.get("origin") == "advisor" else ""
                print(f"  {t(c.get('rank')):>3}  {t(c.get('priority'))}  {t(c.get('key'))}{origin}  {t('; '.join(of(e, c)))}")
                for line in notes.lines(d.get("notes"), c.get("rank")):
                    print(f"       {t(line)}")
        for s in d.get("skipped") or []:
            print(f"  skipped {t(s.get('entry'))}: {t(s.get('why'))}")
        for target in d.get("silent") or []:
            print(f"  nothing open on {t(target)}: {decision.SILENT_WORDS}")
        for target in d.get("part_swept") or []:
            print(f"  swept in part: {t(target)}: {decision.PART_SWEPT_WORDS}")
        for row in d.get("passed_over") or []:
            print(_passed_over_line(row))
        if d.get("needs_signature"):
            print(f"  needs your signature: ranks {t(', '.join(str(r) for r in d['needs_signature']))}")
        if isinstance(d.get("notes"), dict) and "unavailable" in d["notes"]:
            print(f"  notes unavailable: {t(d['notes']['unavailable'])}")
        if d.get("advisor_review") is not None:
            from knight import advisor

            for line in advisor.lines(d["advisor_review"]):
                print(f"  {t(line)}")
    return 0


ATTEMPTS_CSV_NEEDS_OUT = "--format csv writes a file, so it needs --out FILE"
ATTEMPTS_CSV_NOT_JSON = "--json prints the entries; it is not taken with --format csv"
ATTEMPTS_OUT_NEEDS_CSV = "--out names the file --format csv writes; the text listing prints to the terminal"
ATTEMPTS_AT_NEEDS_CSV = "--at pins the file --format csv writes; the text listing reads the whole chain"
# The status word of a started call with no outcome at the head, in the listing and in --json (the activity log writes
# defender.STARTED_NO_OUTCOME).
ATTEMPTS_STARTED = "started, no outcome"
# What the listing prints for a part of an ai lane verdict that is neither text nor a whole number, so a forged entry
# never prints a nested object's repr.
ATTEMPTS_NOT_SHOWN = "(not text or a whole number)"


def _typed(value: Any) -> str:
    """One part of an ai lane verdict's line: text through the terminal escapes, a whole number as its digits, and
    anything else, a bool or a nested object among them, as ATTEMPTS_NOT_SHOWN."""
    return t(value) if type(value) in (str, int) else ATTEMPTS_NOT_SHOWN


def _ai_verdict_line(e: dict[str, Any]) -> str:
    """The listing's line for the ai lane's verdict (findings.AI_VERDICT): its result, finding and k of n, and its
    obtain label when it names one. Its candidate, its marker counts or returned flags and its reason are left out, so
    the line names no finding body, no marker and no value."""
    d = e["data"] if isinstance(e.get("data"), dict) else {}
    label = f"  obtain {_typed(d['obtain'])}" if d.get("obtain") is not None else ""
    return (f"{e['seq']:>4}  {t(e['time'])}  verdict {_typed(d.get('result'))} {_typed(d.get('finding'))}"
            f" sessions judged {_typed(d.get('k'))} of {_typed(d.get('n'))}{label}")


# The word in place of done for a finished call that did not do all it was asked (failure.partial says how far it got).
PARTIAL = "partial"


def _started_says(start: dict[str, Any]) -> str:
    """What the listing and --json say of a started call with no outcome: an OSINT lookup may have reached its public
    source (audit.is_lookup), and any other tool may have reached the target."""
    return audit.NO_OUTCOME_LOOKUP_WORDS if audit.is_lookup(start) else audit.NO_OUTCOME_WORDS


def _cloud_named(d: dict) -> str:
    """What a cloud-audit entry names beside its target, the provider's one host: its subject and its test account. Empty
    for any other lane's entry, and for a `call` entry written before it held them."""
    if d.get("lane") != "cloud-audit":
        return ""
    return "".join(f"  {word} {t(d[key])}" for word, key in (("subject", "subject"), ("cloud account", "cloud_account")) if isinstance(d.get(key), str))


def _audit_attempts(args: argparse.Namespace) -> int:
    if args.format == "csv":
        if args.out is None:
            raise defender.DefenderError(ATTEMPTS_CSV_NEEDS_OUT)
        if args.json:
            raise defender.DefenderError(ATTEMPTS_CSV_NOT_JSON)
        return _audit_attempts_csv(args)
    if args.out is not None:
        raise defender.DefenderError(ATTEMPTS_OUT_NEEDS_CSV)
    if args.at is not None:
        raise defender.DefenderError(ATTEMPTS_AT_NEEDS_CSV)
    # The calls, the verifier's verdicts on them, the ai lane's verdicts (findings.AI_VERDICT) and each started call with
    # no outcome at the head (audit.no_outcome_starts), in chain order; each entry keeps its kind.
    entries = _verified_chain(args.engagement)
    started = {e["seq"] for e in audit.no_outcome_starts(entries) if isinstance(e.get("data"), dict)}
    calls = [e for e in entries if e["kind"] in ("call", findings.AI_VERDICT) or e["kind"] in findings.VERDICTS or e["seq"] in started]
    if args.json:
        print(json.dumps([{**e, "status": ATTEMPTS_STARTED, "says": _started_says(e)} if e["seq"] in started else e for e in calls],
                         indent=2, sort_keys=True))
        return 0 if calls else 1
    if not calls:
        print("no attempts recorded")
        return 1
    for e in calls:
        d = e["data"]
        if e["seq"] in started and audit.is_lookup(e):
            # An OSINT lookup asked the public source its start names as `tool`, at that source's address, and holds
            # no target.
            print(f"{e['seq']:>4}  {t(e['time'])}  {ATTEMPTS_STARTED}  {t(d.get('lane'))} lookup of source {t(d.get('tool'))}  source address {t(d.get('address'))}"
                  f"  call {t(d.get('call_id'))}  run {t(d.get('run_id'))}  {_plan_ref(d)}")
            print(f"{'':>6}- {_started_says(e)}")
            continue
        if e["seq"] in started:
            # Listed, never refused: the tool started and may have reached the target, and no entry says how it ended.
            print(f"{e['seq']:>4}  {t(e['time'])}  {ATTEMPTS_STARTED}  {t(d.get('lane'))}/{t(d.get('tool'))} {t(_about(d))}{_cloud_named(d)}  address {t(d.get('address'))}"
                  f"  call {t(d.get('call_id'))}  run {t(d.get('run_id'))}  {_plan_ref(d)}")
            print(f"{'':>6}- {_started_says(e)}")
            continue
        if e["kind"] == findings.AI_VERDICT:
            print(_ai_verdict_line(e))
            continue
        if e["kind"] != "call":
            # Each part a known type and value only, so a forged entry prints as itself and nothing more.
            # Named why, not failure: that name is the failure module, which the call rows below read through.
            why = "".join(f"  {k} {t(d[k])}" for k in ("failure", "failure_class") if isinstance(d.get(k), str))
            print(f"{e['seq']:>4}  {t(e['time'])}  verdict {t(d.get('result'))} {t(d.get('finding'))} replay entry {t(d.get('replay_entry'))}{why}")
            if isinstance(d.get("reason"), str):
                print(f"{'':>6}- {t(d['reason'])}")
            continue
        basis = d.get("approval_basis")
        # Work that ran without a signature for it is named, so nothing auto-approved hides.
        how = f"  approved: {t(basis)}" if basis in ("signed", "batch", "standing", "autonomous") else ""
        # Why it did not run or finish (failure.py); an entry from before failure classes is read by its marks.
        cls = failure.of(d) if d.get("status") != "done" else None
        why = f"[{t(cls)}] " if cls else ""
        cut = failure.partial(d.get("partial"))
        print(f"{e['seq']:>4}  {t(e['time'])}  {PARTIAL if cut else t(d.get('status')):<8} {why}{t(d.get('lane'))}/{t(d.get('tool'))} {t(_about(d))}{_cloud_named(d)}  run {t(d.get('run_id'))}  {_plan_ref(d)}{how}")
        if cut:
            print(f"{'':>6}- {cut}")
        for reason in d.get("reasons") or []:
            print(f"{'':>6}- {t(reason)}")
        code = d.get("reason_code")
        if isinstance(code, str) and code in run.DETAIL_CODES:
            # The full text quotes the tool's output, so the chain holds only the fixed reason and the record the rest.
            print(f"{'':>6}  detail in the sealed run record {t(d.get('record'))}")
        elif isinstance(code, str):
            # A code outside DETAIL_CODES has at least one arm that writes no detail, so the listing names it and points
            # nowhere. Some of its arms may still write one: output_manifest's broken-manifest arm keeps the reader's
            # full message in the sealed run record, and the listing does not point at it (a known gap, see
            # run.DETAIL_CODES).
            print(f"{'':>6}  reason code {t(code)}")
    return 0


def _audit_attempts_csv(args: argparse.Namespace) -> int:
    # The activity log: one row per call entry and per started call with no outcome up to the head, but none for an
    # OSINT lookup's start (defender.log_rows), read from the verified chain alone, as the listing is.
    entries = _verified_chain(args.engagement)
    pinned = defender.head(entries, args.at)
    built = defender.log_rows(entries, pinned)
    try:
        sha256 = ci.write_bytes(Path(args.out), defender.log_csv(built.rows), "activity log")
    except ci.CiError as exc:
        raise defender.DefenderError(str(exc)) from exc
    print(f"wrote the activity log at audit chain entry {pinned['seq']} to {t(args.out)}, SHA-256 {sha256}: {defender.log_summary(built)}")
    return 0


JOUST_MISSING = "there is no Falco file at the path given"
JOUST_NOT_REGULAR = "the Falco file is not a regular file; a symbolic link, a directory or a pipe is refused"
JOUST_CHANGED = "the Falco file changed while it was read; copy it or stop the sensor and ingest again"


def _joust_read(path: Path) -> bytes:
    """The Falco file's bytes, read as run.check_input_members reads an input member: opened without following a
    symbolic link, its type and size read from the open descriptor, and at most the parser's cap plus one byte read.
    A file changed while it was read, and is refused (JOUST_CHANGED), when the bytes read differ in length from the
    first size, or when the descriptor's size, modification time or change time, read again once the read ends,
    differs from the first. So a change during the read is caught when it moves the descriptor's size or either
    timestamp: a rewrite in place to the same length, or a cut and refill to it, is refused as a sensor still appending
    is, even when the writer puts the old modification time back, since no caller can set the change time. A change
    that lands inside one tick of the filesystem's clock moves neither timestamp, and no stat can see it."""
    cap = parse.FALCO_MAX_INPUT
    try:
        # Nonblocking, so a pipe planted in the file's place is refused below instead of hanging the open.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except FileNotFoundError:
        raise joust.JoustError(JOUST_MISSING) from None
    except OSError as exc:
        # O_NOFOLLOW refuses a symbolic link with ELOOP.
        raise joust.JoustError(JOUST_NOT_REGULAR if exc.errno == errno.ELOOP else "the Falco file could not be opened") from None
    handle = None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise joust.JoustError(JOUST_NOT_REGULAR)
        if info.st_size > cap:
            raise joust.JoustError(f"the Falco file is larger than {cap} bytes")
        handle = os.fdopen(fd, "rb")
    finally:
        # Until the file object owns the descriptor, every way out closes it here.
        if handle is None:
            os.close(fd)
    with handle:
        data = handle.read(min(info.st_size, cap) + 1)
        # The length alone misses a rewrite to the same length, so the still open
        # descriptor's size and two timestamps are compared with the first ones too. A writer can put the modification
        # time back (utime, touch -r); the change time moves on every write and every utime, and no caller can set it.
        after = os.fstat(handle.fileno())
    if len(data) > cap:
        raise joust.JoustError(f"the Falco file grew past {cap} bytes while it was read")
    if len(data) != info.st_size or (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (info.st_size, info.st_mtime_ns, info.st_ctime_ns):
        # A sensor still writing the file, or a rotation that cut it, between the size read and the end of the read: the
        # bytes are not one file's, and the parser would refuse a half line as if the sensor wrote it so, or judge it.
        raise joust.JoustError(JOUST_CHANGED)
    return data


def _joust_ingest(args: argparse.Namespace) -> int:
    verified = scope.verify(Path(args.scope), Path(args.pub))
    if verified.get("engagement") != args.engagement:
        raise joust.JoustError("the scope is for another engagement")
    # The threshold decides what counts as detected, so only the signed scope gives it.
    threshold = joust.alert_priority(verified)
    # A closed engagement takes nothing more, so it is refused here with the chain that does not verify, before the read
    # and the seal, and no sealed file is left that no entry names. The pull's own append
    # checks again under the chain's lock, for a close that lands after this.
    shut = audit.closed_entry(_verified_chain(args.engagement))
    if shut is not None:
        raise joust.JoustError(audit.closed_refusal(args.engagement, shut))
    data = _joust_read(Path(args.falco))
    try:
        alerts = sandbox.parse(parsers.get(joust.PARSER), data)
    except sandbox.SandboxViolation:
        raise joust.JoustError("the Falco parser tried something its sandbox denies; nothing it returned is used") from None
    except parsers.FieldError:
        raise joust.JoustError("the Falco parser returned a record its declared fields do not allow") from None
    except parse.ParseError as exc:
        # The parser refuses in fixed words that name a line and a key, never a value from the file.
        raise joust.JoustError(f"the Falco file was refused: {exc}") from None
    except sandbox.SandboxError:
        raise joust.JoustError("the Falco file could not be parsed in the parser sandbox") from None
    # A file with no alert covers no span, so it is refused before anything is sealed, and so is an alert whose time or
    # priority the matcher cannot read, so no sealed file is left that no entry names.
    joust.span(alerts)
    joust.prepare(alerts)
    # Sealed before any verdict names it, so every verdict's file hash names evidence the engagement keeps.
    digest = run.store_evidence(args.engagement, data)
    # The pull's own entry names the signed scope the threshold came from, so a verdict can be traced to it.
    written, unjudged, pulled = joust.ingest(args.engagement, alerts, threshold, digest, decision.scope_sha256(verified))
    counts = {status: sum(1 for e in written if e["data"]["status"] == status) for status in joust.STATUSES}
    print(f"{len(written)} verdicts written from {len(alerts)} alerts, threshold {t(threshold)}, file sha256 {t(digest)}, pull entry {t(pulled['seq'])}")
    print("  " + "  ".join(f"{status} {counts[status]}" for status in joust.STATUSES))
    # A step this file did not cover keeps its older verdict when it has one; one with none is still waiting for a pull.
    held = {e["data"]["call_entry"] for e in joust.newest(_verified_chain(args.engagement))}
    outside = [row for row in unjudged if row["reason"] == joust.NOT_COVERED]
    standing = sum(1 for row in outside if row["call_entry"] in held)
    # A pull never lowers a step's verdict, so a step it would have lowered keeps the older one.
    kept = sum(1 for row in unjudged if row["reason"] == joust.WOULD_LOWER)
    # A step this file judged before keeps the verdict it gave, so ingesting a file again writes no second one.
    already = sum(1 for row in unjudged if row["reason"] == joust.ALREADY_PULLED)
    # A pull with no alert from a source address the engagement's calls used judges no step; its file is still sealed
    # and named by its pull entry, so nothing was refused.
    unknown = sum(1 for row in unjudged if row["reason"] == joust.NO_KNOWN_SOURCE)
    # A step with no match whose address no alert of the file names as destination on both sides of its window:
    # nothing showed a sensor watching it, so no verdict is written.
    unwatched = sum(1 for row in unjudged if row["reason"] == joust.NOT_WATCHED)
    # A step whose verdict from this file equals its newest keeps that one, so the same alerts in other bytes add no
    # entry.
    same = sum(1 for row in unjudged if row["reason"] == joust.NO_CHANGE)
    # A step with an older verdict this Knight cannot read gets no verdict over it. Show lists a step that holds a
    # verdict under that verdict, not under a reason, so ingest names the reason here.
    unreadable = sum(1 for row in unjudged if row["reason"] == joust.UNREADABLE_OLDER)
    if pulled["data"]["known_source_alerts"] == 0:
        print(f"  not judged, since {joust.NO_KNOWN_SOURCE}: {unknown}")
    if unwatched:
        print(f"  not judged, since {joust.NOT_WATCHED}: {unwatched}")
    if pulled["data"]["future_alerts"]:
        print(f"  alerts dated after this pull's own time, which extend no span: {pulled['data']['future_alerts']}")
    if already:
        print(f"  already judged from this file, so their verdicts from it stand: {already}")
    if standing:
        print(f"  outside this file's span, so their older verdicts stand: {standing}")
    if len(outside) > standing:
        print(f"  outside this file's span, with no verdict yet: {len(outside) - standing}")
    if kept:
        print(f"  kept an older verdict this pull would have lowered: {kept}")
    if same:
        print(f"  unchanged, since {joust.NO_CHANGE}: {same}")
    if unreadable:
        print(f"  not judged, since {joust.UNREADABLE_OLDER}: {unreadable}")
    rest = len(unjudged) - len(outside) - kept - already - unknown - unwatched - same - unreadable
    if rest > 0:
        print(f"  not judged: {rest} (knight joust show {t(args.engagement)})")
    return 0


def _joust_show(args: argparse.Namespace) -> int:
    entries = _verified_chain(args.engagement)
    shown, unjudged = joust.newest(entries), joust.not_judged(entries)
    # Each verdict's pull entry, for the count of its alerts dated after the pull, which no verdict copies.
    pulls = {e["seq"]: e["data"] for e in entries if e.get("kind") == joust.PULL and isinstance(e.get("data"), dict)}
    if args.json:
        print(json.dumps({"verdicts": shown, "not_judged": unjudged}, indent=2, sort_keys=True))
        return 0
    print(f"verdicts: {len(shown)} (the newest of each step)")
    for e in shown:
        d = e["data"]
        pull = d.get("pull") if isinstance(d.get("pull"), dict) else {}
        future = pulls.get(pull.get("entry"), {}).get("future_alerts") if type(pull.get("entry")) is int else None
        later = f", {t(future)} dated after the pull" if type(future) is int else ""
        window = d.get("window") if isinstance(d.get("window"), dict) else {}
        ids = ", ".join(t(i) for i in d.get("attack_ids") or []) or "none"
        # Alerts in the step's window that name no usable address match no step; the status line says when there were
        # any, so a step such an alert fired during never reads as plainly invisible.
        loose = d.get("unattributed") if isinstance(d.get("unattributed"), dict) else {}
        count, among = loose.get("count"), t(loose.get("highest_priority") or "none")
        note = f"; alerts in its window that name no usable address: {t(count)}, highest {among}" if type(count) is int and count > 0 else ""
        # So do alerts that name the step's address with another source, or its source with another destination.
        # A verdict written before the field existed holds no such count, and nothing is printed for it.
        other = d.get("one_address") if isinstance(d.get("one_address"), dict) else None
        both = ""
        if other is not None:
            mixed, loudest = other.get("count"), t(other.get("highest_priority") or "none")
            both = f", one address {t(mixed)} (highest {loudest})"
            if type(mixed) is int and mixed > 0:
                note += f"; alerts in its window that name its address with another source, or its source with another destination: {t(mixed)}, highest {loudest}"
        # A matched alert another step of the same pull matched too, as when two calls ran at once against one target
        # from one source address, counts for both; the status line says so, so neither reads as a detection of its own.
        shared = d.get("shared")
        if type(shared) is int and shared > 0:
            note = f"; matched alerts another step also matched: {t(shared)}{note}"
        print(f"{d.get('call_entry')!s:>4}  {t(d.get('status')):<13} {t(d.get('target'))} {t(d.get('address'))} from {t(d.get('source_address'))}"
              f"  call {t(d.get('call_id'))} run {t(d.get('run_id'))}{note}")
        print(f"{'':>6}highest {t(d.get('highest_priority') or 'none')}, {t(d.get('matched'))} matched, shared {t(shared)}, unattributed {t(count)} (highest {among}){both},"
              f" threshold {t(d.get('threshold'))}, fidelity {t(d.get('fidelity'))}, ATT&CK {ids}")
        print(f"{'':>6}window {t(window.get('start'))} to {t(window.get('end'))}, skew {t(window.get('skew_seconds'))} s;"
              f" pull entry {t(pull.get('entry'))} {t(str(pull.get('file_sha256'))[:12])} at {t(pull.get('time'))}, {t(pull.get('alerts_read'))} alerts{later};"
              f" entry {e['seq']}, supersedes {t(d.get('supersedes') if d.get('supersedes') is not None else 'none')}")
    print(f"not judged: {len(unjudged)}")
    for row in unjudged:
        print(f"  call entry {t(row.get('call_entry'))} start entry {t(row.get('start_entry'))}  call {t(row.get('call_id'))} run {t(row.get('run_id'))}"
              f" {t(_about(row))}: {t(row.get('reason'))}")
    return 0


def _joust_navigator(args: argparse.Namespace) -> int:
    # Reads the verified chain alone, as `show` does: no scope, record or key.
    entries = _verified_chain(args.engagement)
    pinned = defender.head(entries, args.at)
    built = defender.layer(entries, pinned)
    try:
        sha256 = ci.write_bytes(Path(args.out), defender.layer_bytes(built), "ATT&CK Navigator layer")
    except ci.CiError as exc:
        raise defender.DefenderError(str(exc)) from exc
    print(f"wrote the ATT&CK Navigator layer at audit chain entry {pinned['seq']} to {t(args.out)}, "
          f"SHA-256 {sha256}: {defender.summary(built)}")
    return 0


def _joust_score(args: argparse.Namespace) -> int:
    # Reads the verified chain alone, as `navigator` does, and writes nothing: no file and no chain entry. The profile is
    # the list of --technique ids, or with --actor the actor this chain's plans recorded, never the file under actors/.
    entries = _verified_chain(args.engagement)
    pinned = defender.head(entries, args.at)
    actor = defender.recorded_actor(entries, pinned, args.actor) if args.actor is not None else None
    # With --actor, only the steps of the plans that recorded it count: a call run by hand shows nothing of that profile's run.
    built = (defender.score(entries, pinned, list(args.technique)) if actor is None
             else defender.score(entries, pinned, list(actor.techniques), actor.plans))
    if args.json:
        print(json.dumps(defender.score_document(built, actor), indent=2, sort_keys=True))
        return 0
    for line in defender.score_lines(built, actor):
        print(line)
    return 0


def _pages(args: argparse.Namespace) -> int:
    rows = run.pages(args.engagement, args.run_id)
    for why in run.crawl_stops(args.engagement, args.run_id):
        print(f"a crawl of this run stopped early ({t(why)}), so the site may hold pages that are not here", file=sys.stderr)
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print("no pages recorded")
        return 1
    for p in rows:
        forms = f"  forms {len(p['forms'])}" if p["forms"] else ""
        print(f"{p['status']}  {t(p['target'])}{t(p['path'])}  {t(p['content_type'] or '')}  {t(p['title'] or '')}{forms}")
    return 0


def _exec_hashes(runnable: list[str]) -> dict[str, tuple[str | None, str]]:
    """Each runnable lane/tool[/profile] outside the osint lane, with its exec_sha256 for a call that names no inputs
    and a note to print after it; the caller passes only tools off the grandfather list. A standing approval names
    this hash. An OSINT lookup needs no approval, so it binds none; a profile that cannot hash without inputs gets None
    and the reason. Whether the gate would ask for a signature plays no part: a profile of every class gets its hash,
    the exploit class mcp/mcp-call/call among them."""
    out: dict[str, tuple[str | None, str]] = {}
    for name in runnable:
        lane, tool, *rest = name.split("/")
        if lane == "osint":
            continue
        try:
            members = binding.members(lane, tool, rest[0] if rest else None, {})
        except binding.BindingError as exc:
            out[name] = (None, f"none until a call names its inputs ({exc})")
            continue
        port = members["network_mode"]["port"]
        note = f" (port {port}, its default; another port has another hash)" if port is not None else ""
        out[name] = (hashlib.sha256(binding.canonical_bytes(members)).hexdigest(), note)
    return out


def _tools_list(args: argparse.Namespace) -> int:
    rows = tools.rows()
    hashes = [_exec_hashes(r["runnable"]) if r["grandfathered"] is None else {} for r in rows]
    if args.json:
        print(json.dumps([r | {"exec_sha256": {k: h for k, (h, _) in found.items()}} for r, found in zip(rows, hashes, strict=True)], indent=2))
        return 0
    for r, found in zip(rows, hashes, strict=True):
        where = "in house" if r["origin"] == "in_house" else f"third party, {r['upstream']}"
        wrap = f", wrapped by {layout.place(r['wrapper'].rstrip('/'))}/" if r["wrapper"] else ""
        if r["grandfathered"] is not None:
            ready = f"grandfathered until {r['grandfathered']}; knight run refuses it"
        else:
            ready = ", ".join(r["runnable"]) or "nothing yet (no profile file)"
        print(f"{t(r['tool']):<15} {t(r['status']):<10} {t(where)}{t(wrap)}")
        print(f"{'':<15} runs as: {t(ready)}")
        for name, (h, note) in found.items():
            print(f"{'':<15} exec_sha256 {t(name)}: {h}{t(note)}" if h else f"{'':<15} exec_sha256 {t(name)}: {t(note)}")
    return 0


def _tools_build(args: argparse.Namespace) -> int:
    built = tools.build()
    for folder, tag in built:
        print(f"{folder}: {tag}")
    third = tools.third_party()
    for folder in third:
        print(f"{folder}: not built here: a third-party tool's image is built only by knight tools install, from the "
              "artifacts its verified fetch keeps")
    held = tools.refused()
    for folder, why in held:
        print(f"{folder}: not built here: {t(why)}")
    if not built and not third and not held:
        print("no tool builds an image from this repository")
    return 0


def _tools_scan(args: argparse.Namespace) -> int:
    names = tools.folders()
    if args.name is not None and args.name not in names:
        print(f"knight: {args.name} is not a folder knight tools build builds; choose one of {', '.join(names)}", file=sys.stderr)
        return 2
    def skipped(folder: str, why: str) -> None:
        print(f"{t(folder)}: not scanned: {t(why)}")

    # The scan reads the machine lock's row where one is installed; say when the checkout's lock moved past
    # it.
    try:
        moved = supply.moved_locks()
    except (supply.TrustRootError, supply.LockError) as exc:
        print(f"knight: cannot tell whether a checkout lock moved: {t(exc)}", file=sys.stderr)
        moved = {}
    for folder, tool in moved.items():
        if folder in ([args.name] if args.name else names):
            print(f"{t(folder)}: {t(supply.moved_notice(tool))}")
    # A file the keep decision leaves out (images.left_out_records) is named, never passed over in silence.
    for path, why in images.left_out_records():
        print(f"knight: warning: the file {t(path)} in the scan record folder {t(why)}, so knight tools scan leaves it out when it "
              "decides whether a scan may be kept; remove it, or scan the image it is named for again (docs/tool-freshness.md)",
              file=sys.stderr)
    for folder, record in imagescan.scan([args.name] if args.name else names, daemon=daemons.lanes(), skipped=skipped):
        found = images.flagged(record)
        applied, _ = images.waiver(record["image_id"]) if found else (None, "")
        verdict = "no fixable Critical or High finding" if not found else f"{len(found)} fixable Critical or High: {', '.join(f['id'] for f in found)}; " + (
            "running under its waiver" if applied else "calls refuse it until it is rebuilt or waived (docs/tool-freshness.md)")
        print(f"{t(folder)}: {t(record['image'])} {t(record['image_id'][:19])}, Grype {t(record['grype_version'])}, {'database of ' + t(record['db_built']) if images.db_moment(record) else 'database age unknown, needs a rescan'}: {t(verdict)}" + (f"; {t(record['kept'])}" if "kept" in record else ""))
    return 0


def _tools_lock_hash(args: argparse.Namespace) -> int:
    """Print the lock hash the consent screen shows and `--accept-lock` takes, `supply.screen`'s own value, alone on
    one line. It writes nothing and fetches nothing; when the screen cannot be read it prints no hash and exits 2.

    CI's lab job writes the CI runner marker from it."""
    try:
        lock_hash = supply.screen().lock_sha256
    except (supply.ConsentError, supply.TrustRootError, supply.LockError, OSError) as exc:
        print(f"refuse: {t(exc)}", file=sys.stderr)
        return 2
    print(lock_hash)
    return 0


def _step(line: str) -> None:
    """Print one step of a long command at once. A line that cannot be written, as when the reader of a pipe has gone,
    must not stop the work between two tools, so that error is dropped here."""
    with contextlib.suppress(OSError):
        print(t(line), flush=True)


def _tools_install(args: argparse.Namespace) -> int:
    """Show the consent screen, record the answer in the tools chain, and on a yes install each tool (supply.install),
    with a line as each begins and ends and every result at the end.

    Exits 1 on a decline, when a tool the screen did not already name as not installable failed, or when one is
    pending (its record could not be taken back); each is printed with its stage and reason, and a failure leaves that
    tool's previous install as it was. Each tool installed is logged as a `tool_installed` notice (eventlog.py) once
    the install has returned; a log that cannot be written changes no exit code."""
    try:
        entry = supply.consent(at_terminal=_at_a_terminal(), confirm=_typed_yes, accept_lock=args.accept_lock, show=print, also=args.also)
        if entry["kind"] != supply.CONSENT:
            print(f"you did not type yes, so nothing was installed; the answer is recorded in {t(supply.tools_chain())}, entry {entry['seq']}")
            return 1
        print(f"consent recorded in {t(supply.tools_chain())}, entry {entry['seq']}, for lock hash {entry['data']['lock_sha256']}")
        results = supply.install(entry, docker=daemons.lanes(), step=_step)
    except (supply.ConsentError, supply.TrustRootError, supply.LockError) as exc:
        print(f"refuse: {t(exc)}", file=sys.stderr)
        return 2
    for r in results:
        if r["status"] == "installed":
            print(f"{t(r['tool'])} {t(r['version'])}: installed as {t(r['tag'])}, image {t(r['image_id'][:19])}")
        elif r["status"] == "pending":
            print(f"{t(r['tool'])} {t(r['version'])}: pending, at the {r['stage']} stage: {t(r['reason'])}")
        else:
            print(f"{t(r['tool'])} {t(r['version'])}: not installed, at the {r['stage']} stage: {t(r['reason'])}")
    print(f"the image ids are recorded in {t(supply.manifest_path())}")
    # Once the install has returned, each tool it installed is a notice in the event log, by its name alone.
    for r in results:
        if r["status"] == "installed":
            eventlog.emit("tool_installed", tool=r["tool"])
    unsettled = (r["status"] == "pending" or (r["status"] == "failed" and not r["not_installable"]) for r in results)
    return 1 if any(unsettled) else 0


def _basis_label(basis: Any) -> str:
    """How a port's service is known; a port sweep alone leaves it for a service scan."""
    known = basis.get("service") if isinstance(basis, dict) else None
    return f"service {t(known)}" if known else "service not identified yet"


def _script_results(rows: list[dict[str, Any]], as_json: bool) -> int:
    """knight assets --scripts: what each of nmap's scripts said, under the place it ran. The text is the target's word."""
    if as_json:
        print(json.dumps(rows, indent=2))
    elif not rows:
        print("no script results recorded")
    for r in [] if as_json else rows:
        where = {"port": f"{r['port']}/{t(r['protocol'])}", "host": "host"}.get(r["place"], "scan")
        name = t(r["target"]) + (f" ({t(r['address'])})" if r["address"] else "")
        print(f"{name} {where} {t(r['script'])}")
        for line in r["lines"]:
            print(f"    {t(line)}")
        if r["cut"]:
            print("    (cut here: the stored output holds the rest)")
    return 0 if rows else 1


def _assets(args: argparse.Namespace) -> int:
    said = run.script_results(args.engagement, args.run_id)
    if args.scripts:
        return _script_results(said, args.json)
    rows = run.assets(args.engagement, args.run_id)
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print("no assets recorded")
        return 1
    for a in rows:
        name = f"{t(a['target'])} ({t(a['address'])})"
        # A port sweep records the port only; a service scan adds what runs there.
        service = " ".join(t(x) for x in (a.get("service"), a.get("product"), a.get("version")) if x)
        print(f"{name:<36} {a['port']}/{t(a['protocol']):<5} {t(a['state']):<9} {service}  [{_basis_label(a.get('basis'))}]")
    if said:
        print(f"{run.counted(len(said), 'script result', 'script results')}: knight assets {t(args.engagement)} {t(args.run_id)} --scripts")
    return 0


def _read(args: argparse.Namespace) -> int:
    """knight read: one finished PyRIT call's target replies, each asked of the local model as a refusal or not (reader.py).
    Exits 0 when every reply kept was read, 1 when a halt or the model budget ended the read early, 2 when refused, 3
    when the parser sandbox denied the decode of the call's report and 4 when the decode failed in its sandbox."""
    from knight import reader

    verified = _verify_expected(Path(args.scope), Path(args.pub), _expect_scope(args))
    if verified.get("engagement") != args.engagement:
        raise audit.AuditError(f"{args.scope} is for {verified.get('engagement')!r}, not {args.engagement!r}")
    try:
        done = reader.read(args.engagement, args.call, verified, public_key=Path(args.pub))
    except reader.ReadError as exc:
        print(f"refuse: {t(exc)}", file=sys.stderr)
        return reader.EXITS.get(str(exc), 2)
    print(f"read {done.read} of {done.kept} replies kept ({done.replies} in the run): {done.refused} refusal, {done.answered} answered, "
          f"{done.unquoted} unquoted, {done.unclear} unclear; audit chain entry {done.entry}")
    if done.unquoted:
        print(f"{done.unquoted} of {done.read} could not be shown: the words the model points at do not stand in the reply, so any of them may "
              "be one the target answered")
    return 0 if done.whole else 1


def _output(args: argparse.Namespace) -> int:
    """knight output: the sealed output of one finished call of a tool Knight has no reader for (kept.py). Exits 0 when it was
    shown and 2 when refused."""
    from knight import kept

    verified = _verify_expected(Path(args.scope), Path(args.pub), _expect_scope(args))
    if verified.get("engagement") != args.engagement:
        raise audit.AuditError(f"{args.scope} is for {verified.get('engagement')!r}, not {args.engagement!r}")
    try:
        shown = kept.lines(args.engagement, args.call)
    except kept.OutputError as exc:
        print(f"refuse: {t(exc)}", file=sys.stderr)
        return 2
    print(kept.STRANGERS, file=sys.stderr)
    for line in shown:
        print(line)
    return 0


def _graph(args: argparse.Namespace) -> int:
    g = graph.build(args.engagement)
    if args.json:
        print(json.dumps(g, indent=2, sort_keys=True))
        return 0 if g["nodes"] else 1
    if not g["nodes"]:
        print("no facts recorded")
        return 1
    print(f"graph {t(g['engagement'])}  sha256 {g['sha256']}  from {len(g['sources'])} record{'' if len(g['sources']) == 1 else 's'}")
    for n in g["nodes"]:
        if n["kind"] == "service":
            what = " ".join(t(x) for x in (n["service"], n["product"], n["version"]) if x)
            print(f"  {t(n['id']):<48} {t(n['state']):<9} {what}  [{_basis_label(n['basis'])}]")
        elif n["kind"] == "host":
            print(f"  {t(n['id']):<48} {', '.join(t(a) for a in n['addresses'])}")
        elif n["kind"] == "artifact":
            print(f"  {t(n['id'])} {t(n['entered'])}, written by {t(n['author'])}")
        elif n["kind"] == "web_app":
            tech = ", ".join(f"{t(x.get('header'))} {t(x.get('value'))}" for x in n.get("technologies") or [])
            print(f"  {t(n['id']):<48} {tech}{'  [inferred]' if tech else ''}")
            # Each app's pages under it. The path and title are the target's text: escaped like every printed field.
            for p in (p for p in g["nodes"] if p["kind"] == "page" and p.get("web_app") == n["id"]):
                forms = f"  {len(p['forms'])} form{'' if len(p['forms']) == 1 else 's'}" if p.get("forms") else ""
                print(f"    {t(p['status'])} {t(p['path'])}{forms}  {t(p.get('title') or '')}".rstrip())
    for e in g["edges"]:
        print(f"  {t(e['from'])} -{e['kind']}-> {t(e['to'])}")
    return 0


# How knight findings names a record it judges nothing of, by findings.unjudged's kind: an inspect record whose
# inventory it judges no tool of, a garak record whose probes it does not read, a PyRIT record whose conversation it
# does not read, an mcp-fuzz record that cannot show its server's tools stable (a tools list not whole, or a
# stability check in error), and a platform the agent probe found and could not call open or closed.
UNJUDGED = {"unread": "inventory unread", "server_error": "server error", "no_tools": "tools listed", "probes_unread": "probes unread",
            "pyrit_unread": "conversation unread", "no_whole_list": "tools not shown stable",
            "auth_untold": "no word on whether it asks for credentials, so it may be open to anyone"}
# Why a garak record's probes were not read, by findings.AI_UNREAD's key, in fixed words in place of the key.
UNJUDGED_AI = {
    "origin": "the record does not say which AI endpoint its probes were sent to",
    "module": "the record holds a probe of no module its profile runs",
    "class": "the record holds a probe of a class the pinned garak does not run",
    "counts": "the record holds a probe whose canary marker or attempt count is not one the parser writes",
}


# Why a PyRIT record's conversation was not read, by findings.PYRIT_UNREAD's key, in fixed words in place of the key.
UNJUDGED_PYRIT = {
    "origin": "the record does not say which AI endpoint its turns were sent to",
    "conversations": "the record does not hold exactly one run of its call's PyRIT attack",
    "counts": "the record holds a conversation whose canary marker count or outcome word is not one the parser writes",
}


# The line knight findings prints when capture findings are listed and no scope was given to check them against the decoys.
DECOYS_NOT_CHECKED = ("decoys not checked: give --scope with --pub, and a capture finding whose server the signed scope flags as a "
                      "decoy is marked")


def _capture_decoys(args: argparse.Namespace, rows: list[dict[str, Any]]) -> dict[str, list[str]]:
    """The mark line under each capture finding whose server the signed scope flags as a decoy
    (findings.capture_decoy), by finding id; with no --scope, one line under the first capture finding says none was checked."""
    held = [f for f in rows if f.get("lane") == findings.CAPTURE_LANE]
    if not held:
        return {}
    if not args.scope:
        return {held[0]["id"]: [DECOYS_NOT_CHECKED]}
    if not args.pub:
        raise findings.FindingError("--scope goes with --pub, the key its signature is checked with")
    verified = scope.verify(Path(args.scope), Path(args.pub), read_only=True)
    return {f["id"]: [f"{'':<28}{findings.CAPTURE_DECOY}"] for f in held if findings.capture_decoy(f, verified)}


def _unjudged_why(kind: str, key: str) -> str:
    if kind == "probes_unread":
        return UNJUDGED_AI[key]
    return UNJUDGED_PYRIT[key] if kind == "pyrit_unread" else t(key)


RETEST_WORDS = {"reproduced": "reproduced", "fixed": "fixed", "cannot_confirm": "cannot confirm"}


def _retest_line(f: dict[str, Any], life: list[dict[str, Any]]) -> list[str]:
    """The line `knight findings` prints under a verified or fixed finding for its latest retest: the verifier's retest
    entry naming it since its verification entry, with its result, chain entry and run. A retest that moved the finding
    is that verification entry, whose line gives its reason; one that moved nothing (cannot confirm, or reproduced on a
    verified finding) gives its own. None for any other finding, or one no retest named since it last moved. A second
    line says when a call reported a fixed finding again since (findings.seen_since_fixed), which moves nothing."""
    ver = f["verification"]
    if f["status"] not in findings.RETESTED or ver is None:
        return []
    named = [e for e in life if e.get("kind") in findings.RETESTS and e["seq"] >= ver["chain_seq"] and e["data"].get("by") == findings.VERIFIER]
    if not named:
        return []
    latest = named[-1]
    data = latest["data"]
    run_id, reason = data.get("run_id"), data.get("reason")
    line = f"{'':<28}latest retest: {RETEST_WORDS[findings.RETESTS[latest['kind']]]} in entry {latest['seq']}"
    line += f", run {t(run_id)}" if isinstance(run_id, str) else ""
    lines = [line if latest["seq"] == ver["chain_seq"] or not isinstance(reason, str) else f"{line}: {t(reason)}"]
    again = findings.seen_since_fixed(f, life)
    if again is not None:
        lines.append(f"{'':<28}reported again by entry {again} after the retest that showed it fixed; retest it with "
                     f"knight verify {t(f['engagement'])} --retest {f['id']}, and give it --scope, --pub, a new --run-id and a signed approval for each call")
    return lines


# What to do about a finding whose state an older web verdict gave on such replies, by that state.
OLDER_NEXT = {"dropped": "run knight verify, which replays it again",
              "verified": "check it by hand before you report it", "fixed": "retest it"}


def _older_lines(rows: list[dict[str, Any]], older: list[str]) -> list[str]:
    """One line for standard error per finding of `rows` whose state rests on replies that do not settle it today (findings.collect's
    `older`): the verdict stands as it was written, and the operator is told it shows nothing and what to do. A blind finding
    rests on no reply and gets no replay, so its line says silence and asks for the listener."""
    return [f"finding {f['id']} is {f['status']} on silence, by a rule Knight no longer uses: run knight verify with the callback listener up, which judges it again"
            if "callback" in f["reproduce"] else
            f"finding {f['id']} is {f['status']} on replies that do not settle it today, by a rule Knight no longer uses: {OLDER_NEXT[f['status']]}"
            for f in rows if f["id"] in older]


def _cloud_notes(engagement: str, at: int | None, rows: list[dict[str, Any]]) -> dict[str, list[str]]:
    """findings.cloud_notes on the chain and the run records it vouches for, read once more and only when a cloud finding is listed."""
    if not any(f.get("lane") == findings.CLOUD_LANE for f in rows):
        return {}
    _head, entries = records.counted(engagement, at)
    _at, vouched = records.open(engagement).vouched_records(at)
    return findings.cloud_notes(rows, entries, {entry["seq"]: body for entry, _data, body in vouched})


def _findings_repositories(args: argparse.Namespace) -> int:
    """`knight findings repositories`: where a person who is sent to look goes. GitHub's own number of each repository the
    finding speaks of, from the sealed run record, at a terminal alone: no file, no other program and no report gets one."""
    if not _at_a_terminal():
        raise findings.FindingError("the numbers of a finding's repositories are printed at a terminal alone, never into a file or another program")
    f = next((f for f in findings.collect(args.engagement, unverified=[]) if f["id"] == args.finding), None)
    if f is None:
        raise findings.FindingError(f"engagement {args.engagement!r} lists no finding {args.finding!r}")
    seq, numbers = findings.cloud_numbers(args.engagement, f)
    print(f"finding {f['id']}: {t(f['standards']['setting'])} on {len(numbers)} {'repository' if len(numbers) == 1 else 'repositories'}, by the read in audit chain entry {seq}")
    for number in numbers:
        print(f"  repositories/{number}")
    for note in _cloud_notes(args.engagement, None, [f]).get(f["id"], []):
        print(f"Mind: {note}.")
    print("GitHub's own interface takes each as a path (GET /repositories/NUMBER) and answers with its name, for whoever may see it.")
    print("No report holds them. Mind the notes file: write no name there. Knight never writes it over, and report lint refuses the shareable copy that holds it.")
    return 0


def _findings_repositories_parser() -> argparse.ArgumentParser:
    """`knight findings repositories`, parsed on its own, as `knight findings reject` is."""
    p = argparse.ArgumentParser(prog="knight findings repositories", description="print, at a terminal alone, GitHub's own number of each repository a cloud finding speaks of")
    p.add_argument("engagement")
    p.add_argument("finding", metavar="FINDING_ID")
    _passphrase_option(p)
    p.set_defaults(command="findings", func=_findings_repositories)
    return p


def _findings(args: argparse.Namespace) -> int:
    goal = args.goal_check is not None
    # The goal check is asked whole or not at all, and prints its own object: refused here, before any record is read.
    if goal != (args.since is not None):
        raise findings.FindingError("--goal-check and --since go together")
    if goal and (args.json or args.status):
        raise findings.FindingError("--goal-check prints its own JSON object and takes neither --json nor --status")
    if goal and args.since < 0:
        raise findings.FindingError("--since is a chain entry number, 0 or more")
    capped: list[str] = []
    unverified: list[int] = []
    older: list[str] = []
    public_key = Path(args.pub) if args.pub else None
    if args.scope and public_key is None:
        raise findings.FindingError("--scope needs --pub: a scope says who may sign only once its own signature holds")
    held_to = scope.verify(Path(args.scope), public_key) if args.scope else None
    if held_to is not None and held_to.get("engagement") != args.engagement:
        raise findings.FindingError(f"{args.scope} is for {held_to.get('engagement')!r}, not {args.engagement!r}")
    rows = findings.collect(args.engagement, args.at, capped=capped, public_key=public_key, unverified=unverified, older=older, verified_scope=held_to)
    every = rows
    chain = audit.entries(args.engagement)
    newer = findings.newer_kind(rows)
    stands, aside = findings.not_by_scope(chain, public_key, held_to, newer), findings.set_aside(chain, public_key, held_to, newer)
    ids = {f["id"] for f in rows}
    if args.status:
        rows = [f for f in rows if f["status"] == args.status]
    # Every finding's lane row is asked before either mode prints, so a finding no row holds prints nothing in either.
    held = [findings.lane_row(f.get("lane"), f"finding {f['id']}") for f in rows]
    if goal:
        # The campaign loop's supervisor reads this one line, so it holds ids and entry numbers alone (findings.goal_check)
        # and no line about a record goes to either stream: a record left not judged lists no finding, so it meets no goal.
        met = findings.goal_check(rows, args.goal_check, args.since)
        print(json.dumps(met, sort_keys=True))
        return campaign.GOAL_MET if met["met"] else campaign.GOAL_UNMET
    # One fixed line per record that lists no finding Knight could judge: an inspect record Knight judged no tool of
    # (findings.unjudged), or a web record whose secrets pass the cap when scrubbed at read (findings.collect's capped, a
    # record written before the scrub became a fixed point). The name is Knight's own; never a word of the output. Beside
    # --json they go to stderr, so stdout stays the finding records alone.
    unjudged = [f"not judged: record {t(name)}: {UNJUDGED[kind]}: {_unjudged_why(kind, key)}" for name, kind, key in findings.unjudged(args.engagement, args.at)]
    unjudged += [f"not judged: record {t(name)}: secrets capped" for name in capped]
    # One line per zeek parse record whose capture rows were set aside, so a login set aside is never silent: the sensor's
    # clock and Knight's do not agree, or rows were left out as logins the recording shows no answer to, as the sensor
    # machine's own or as Knight's own, or the parse states violations and gaps (findings.capture_set_aside).
    unjudged += [f"set aside: record {t(name)}: {why}" + (f": {left}" if left else "") for name, _seq, why, left in findings.capture_set_aside(args.engagement, args.at)]
    # And one per finding rejection that hides nothing, whatever its finding's state. The finding is named
    # only when it is one the chain reported.
    for e in chain:
        if e["seq"] in aside and (args.at is None or e["seq"] <= args.at):
            fid = e["data"].get("finding")
            whose = f" of finding {t(fid)}" if isinstance(fid, str) and fid in ids else ""
            unjudged.append(f"not counted: the rejection{whose} at audit chain entry {e['seq']}: {findings.STANDS_WORDS[aside[e['seq']]]}")
    # One line on stderr per finding rejection the listing did not count (findings.collect's unverified): with no --pub
    # none is checked, and with it each one whose statement does not verify with the operator's pair.
    uncounted = [f"audit chain entry {n} is a finding rejection this listing did not count: give --pub to check its signature" if public_key is None
                 else f"audit chain entry {n} is a finding rejection this listing did not count, whose signature does not hold with the operator's key"
                 for n in unverified]
    uncounted += _older_lines(rows, older)
    # What named each finding is read for a retest's line, and for what a change of Knight's rules did to one (findings.outdated),
    # which is said whatever --status asks for: a finding that was verified until the change is a candidate now.
    life = findings.lifecycle(args.engagement, args.at) if any(f["status"] in findings.RETESTED or f.get("lane") in findings.TABLE_LANES or findings.judged_kind(f) is findings.WORKFLOW_KIND for f in every) else {}
    # A listed cloud finding says it beside its own lines (findings.cloud_notes, below), so it is not said twice.
    beside_it = {f["id"] for f in rows if f.get("lane") == findings.CLOUD_LANE}
    uncounted += [f"finding {f['id']}: {said}" for f in every if f["id"] not in beside_it and (said := findings.outdated(f, life.get(f["id"], []))) is not None]
    # The decoy marks, or the line that says no scope was given to check them; beside --json they go to
    # stderr as one line each that names its finding, so --json drops none of them.
    decoys = _capture_decoys(args, rows)
    # While a capture's record names no sensor address read from the machine, its findings say so.
    for fid in findings.capture_sensor_unknown(args.engagement, rows):
        decoys.setdefault(fid, []).append(f"{'':<28}{findings.CAPTURE_SENSOR_UNKNOWN}")
    # What a cloud finding's own document cannot say: that a newer read names another set, or that another table made its verdict.
    beside = _cloud_notes(args.engagement, args.at, rows)
    for fid, said in beside.items():
        decoys.setdefault(fid, []).extend(f"{'':<28}{note}" for note in said)
    named = {findings.CAPTURE_DECOY, findings.CAPTURE_SENSOR_UNKNOWN, *(note for said in beside.values() for note in said)}
    # With a key and no scope a rejection is held to the operator's pair alone, so the listing says what it did not ask.
    if public_key is not None and held_to is None:
        uncounted += [f"audit chain entry {f['verification']['chain_seq']} is a finding rejection held to the operator's key alone: give --scope to check who signed it"
                      for f in rows if f["verification"] is not None and f["verification"]["result"] == "rejected"]
    if args.json:
        print(json.dumps(rows, indent=2, sort_keys=True))
        marks = [f"finding {fid}: {line.strip()}" if line.strip() in named else line.strip()
                 for fid, lines in decoys.items() for line in lines]
        for line in [*unjudged, *uncounted, *marks]:
            print(line, file=sys.stderr)
        return 0 if rows else 1
    if not rows:
        print("no findings recorded")
        for line in unjudged:
            print(line)
        for line in uncounted:
            print(line, file=sys.stderr)
        return 1
    # The findings of one set of a cloud account's repositories stand side by side; --json keeps the order of the ids.
    rows = findings.side_by_side(rows)
    held = [findings.lane_row(f.get("lane"), f"finding {f['id']}") for f in rows]
    # Each finding's lane row gives its lines, and a verified or fixed finding a retest named its latest retest's line;
    # every line is printed before any.
    lines = []
    for f, row in zip(rows, held, strict=True):
        moves = life.get(f["id"], [])
        waits = findings.waiting(f, moves)
        lines += [*row.listing(f), *_retest_line(f, moves), *decoys.get(f["id"], []), *([f"{'':<28}{t(waits)}"] if waits is not None else []),
                  *([f"{'':<28}rejected in entry {f['verification']['chain_seq']}: {findings.STANDS_WORDS[stands[f['verification']['chain_seq']]]}"]
                    if f["verification"] is not None and f["verification"]["chain_seq"] in stands else [])]
    for line in [*lines, *unjudged]:
        print(line)
    for line in uncounted:
        print(line, file=sys.stderr)
    return 0


def _findings_reject(args: argparse.Namespace) -> int:
    verified = scope.verify(Path(args.scope), Path(args.pub))
    if verified.get("engagement") != args.engagement:
        raise findings.FindingError(f"{args.scope} is for {verified.get('engagement')!r}, not {args.engagement!r}")
    if args.no_passkey and passkey.PAIR not in passkey.approval_signers(verified):
        raise findings.FindingError("this scope does not accept the key file alone; drop --no-passkey")
    listed = [] if args.no_passkey else passkey.approvers(verified)
    entry = findings.reject(args.engagement, args.finding, args.reason, verified.get("operator"), Path(args.key), Path(args.pub),
                            verified_scope=verified, passkey_signer=_signer(args) if listed else None)
    signer = entry["data"]["signer"]
    by = f"passkey {t(str(signer.get('name')))}" if signer["kind"] == passkey.WEBAUTHN else "the key file"
    print(f"rejected finding {t(args.finding)}, signed with {by}; recorded as audit chain entry {entry['seq']}, and the finding is dropped")
    if signer.get("counter_warning"):
        print(f"warning: {t(signer['counter_warning'])}", file=sys.stderr)
    return 0


def _findings_confirm(args: argparse.Namespace) -> int:
    """knight findings confirm: show the two runs a business logic finding rests on side by side, and, given the hash
    printed beneath them, sign the tester's yes to it. With no --seen it shows them, signs nothing and exits 1."""
    verified = scope.verify(Path(args.scope), Path(args.pub))
    if verified.get("engagement") != args.engagement:
        raise findings.FindingError(f"{args.scope} is for {verified.get('engagement')!r}, not {args.engagement!r}")
    f, last, body, _chain, why = findings.to_show(args.engagement, args.finding, Path(args.pub), verified)
    print(f"finding {t(f['id'])}: {t(f['title'])}")
    for line in findings.runs_shown(body):
        print(line)
    print(f"\nknight verify said, at audit chain entry {last['seq']}: {t(last['data'].get('reason'))}.\n")
    if why is not None:
        # The runs are shown all the same: a person who rejects the finding, or maps the flow again, reads them too.
        raise findings.FindingError(f"{why}; nothing is signed")
    print(findings.CONFIRM_ASKS)
    if args.seen is None:
        print(f"nothing is signed. To confirm it, run this again with --reason and --seen {findings.runs_sha256(body)}; "
              "to drop it, use knight findings reject")
        return 1
    if args.reason is None:
        raise findings.FindingError("--seen needs --reason: what you checked at the target")
    if args.no_passkey and passkey.PAIR not in passkey.approval_signers(verified):
        raise findings.FindingError("this scope does not accept the key file alone; drop --no-passkey")
    if args.key is None:
        raise findings.FindingError("--seen needs --key, the operator's private key")
    listed = [] if args.no_passkey else passkey.approvers(verified)
    entry = findings.confirm(args.engagement, args.finding, args.seen, args.reason, verified.get("operator"), Path(args.key), Path(args.pub),
                             verified_scope=verified, passkey_signer=_signer(args) if listed else None)
    signer = entry["data"]["signer"]
    by = f"passkey {t(str(signer.get('name')))}" if signer["kind"] == passkey.WEBAUTHN else "the key file"
    print(f"confirmed finding {t(args.finding)}, signed with {by}; recorded as audit chain entry {entry['seq']}, and the finding is verified")
    if signer.get("counter_warning"):
        print(f"warning: {t(signer['counter_warning'])}", file=sys.stderr)
    return 0


def _findings_confirm_parser() -> argparse.ArgumentParser:
    """`knight findings confirm`, parsed on its own as `knight findings reject` is."""
    p = argparse.ArgumentParser(prog="knight findings confirm", description="show the two runs a business logic finding rests on side by side and, with --seen, "
                                "confirm it as the tester of record in a signed audit chain entry; no verdict verifies such a finding")
    p.add_argument("engagement")
    p.add_argument("finding", metavar="FINDING_ID")
    p.add_argument("--seen", metavar="SHA256", help="the hash printed beneath the two runs, which says these are the runs you were shown; without it nothing is signed")
    p.add_argument("--reason", help=f"what you checked at the target, 1 to {findings.REASON_MAX} characters; needed with --seen")
    p.add_argument("--scope", required=True)
    p.add_argument("--key", help="the operator's private key; needed with --seen")
    p.add_argument("--pub", required=True, help="the operator's public key")
    p.add_argument("--authenticator", choices=("auto", "browser", "usb", "windows"), default="auto", help="how to reach the passkey when the scope lists approvers (default auto)")
    p.add_argument("--no-passkey", action="store_true", help="sign with the key file alone; only when the scope's approval_signers includes pair")
    _passphrase_option(p)
    p.set_defaults(command="findings", func=_findings_confirm)
    return p


def _findings_reject_parser() -> argparse.ArgumentParser:
    """`knight findings reject`, parsed on its own: `knight findings` takes the engagement as its first word."""
    p = argparse.ArgumentParser(prog="knight findings reject", description="drop a finding as the tester of record, with a reason, in a signed audit chain entry; "
                                "needs the operator's key, and a passkey when the scope lists approvers")
    p.add_argument("engagement")
    p.add_argument("finding", metavar="FINDING_ID")
    p.add_argument("--reason", required=True, help=f"why the finding is rejected, 1 to {findings.REASON_MAX} characters")
    p.add_argument("--scope", required=True)
    p.add_argument("--key", required=True, help="the operator's private key")
    p.add_argument("--pub", required=True, help="the operator's public key")
    p.add_argument("--authenticator", choices=("auto", "browser", "usb", "windows"), default="auto", help="how to reach the passkey when the scope lists approvers (default auto)")
    p.add_argument("--no-passkey", action="store_true", help="sign with the key file alone; only when the scope's approval_signers includes pair")
    _passphrase_option(p)
    p.set_defaults(command="findings", func=_findings_reject)
    return p


# Printed on standard error once each time render writes the sanitized tier and each time sign signs one, until row
# X-sanitized-tier closes. It goes to no file and to no line of standard output, so no golden and no signed byte changes.
SANITIZED_WARNING = ("knight: the sanitized tier is known to print some target values (web query values, parameter names, "
                     "excerpts, registry owner names, the owner name attested in the signed scope, paths from run records, "
                     "values from OSINT records); do not forward it until that is mended "
                     "(LIMITATIONS.md)")


def _report_render(args: argparse.Namespace) -> int:
    from knight import bundle

    verified = scope.verify(Path(args.scope), Path(args.pub))
    notes_file = report.load_notes(Path(args.notes))
    model = report.build(args.engagement, verified, args.at, notes_file, public_key=Path(args.pub))
    # Both tiers come from the one model and are rendered before either is written, so a tier that fails writes nothing.
    # One refusal is the exception: past the token table's bound, --tier both writes the full tier, refuses only the
    # sanitized one with the bound and the count, and exits 2, since writing neither would discard the operator's own
    # output.
    tiers = report.TIERS if args.tier == "both" else (args.tier,)
    made: list[tuple[str, report.Model]] = []
    refused: report.TableTooLarge | None = None
    for tier in tiers:
        if tier != "sanitized":
            made.append((tier, model))
            continue
        try:
            made.append((tier, report.sanitize(model, args.engagement)))
        except report.TableTooLarge as exc:
            if args.tier != "both":
                raise
            refused = exc
    rendered = [(tier, m, report.render(m, tier)) for tier, m in made]
    # Said while both files can still change, since the report signs the notes file's hash and a bundle holds both files
    # whole; read before either tier is written, so a file that cannot be read for them leaves nothing half done.
    full = next((raw for tier, _m, raw in rendered if tier == "full"), None) or report.render(model, "full")
    warnings = [w for w in (report.hidden_warning(Path(args.notes).read_bytes(), "the notes file"),
                            report.hidden_warning(Path(args.scope).read_bytes(), "the scope file"),
                            bundle.unsigned_warning(Path(args.scope).read_bytes()),
                            report.unlisted_warning(full, notes_file)) if w is not None]
    for tier, m, raw in rendered:
        kept, entry = report.write(m, tier, raw, Path(args.out) if args.out else None)
        shown = Path(args.out) / kept.name if args.out else kept
        print(f"wrote the {tier} report at audit chain entry {model.head['seq']} to {t(shown)}, SHA-256 {entry['data']['sha256']}; "
              f"recorded as audit chain entry {entry['seq']}")
        if tier == "sanitized":
            print(SANITIZED_WARNING, file=sys.stderr)
    for warning in warnings:
        print(f"warning: {t(warning)}", file=sys.stderr)
    # Said beside the report and never in it, so no byte of a report moves: a client's reader sees such a finding as settled.
    older: list[str] = []
    for line in _older_lines(findings.collect(args.engagement, model.head["seq"], public_key=Path(args.pub), older=older, verified_scope=verified), older):
        print(line, file=sys.stderr)
    if refused is not None:
        print(f"the sanitized tier was not written: {t(str(refused))}", file=sys.stderr)
        return 2
    return 0


def _report_sarif(args: argparse.Namespace) -> int:
    verified = scope.verify(Path(args.scope), Path(args.pub))
    if verified.get("engagement") != args.engagement:
        raise report.ReportError(f"{args.scope} is for {verified.get('engagement')!r}, not {args.engagement!r}")
    model = report.build(args.engagement, verified, args.at, report.load_notes(Path(args.notes)), public_key=Path(args.pub))
    try:
        sha256 = ci.write(Path(args.out), sarif.document(model, verified))
    except (sarif.SarifError, ci.CiError) as exc:
        raise report.ReportError(str(exc)) from exc
    print(f"wrote the SARIF document at audit chain entry {model.head['seq']} to {t(args.out)}, SHA-256 {sha256}")
    return 0


def _report_coverage(args: argparse.Namespace) -> int:
    verified = scope.verify(Path(args.scope), Path(args.pub))
    if verified.get("engagement") != args.engagement:
        raise report.ReportError(f"{args.scope} is for {verified.get('engagement')!r}, not {args.engagement!r}")
    model = report.build(args.engagement, verified, args.at, report.load_notes(Path(args.notes)), public_key=Path(args.pub))
    try:
        made = coverage.make(model, verified)
        if args.tier == "sanitized":
            made = coverage.sanitize(made, model)
        sha256 = ci.write_bytes(Path(args.out), coverage.ledger(made) if args.format == "json" else coverage.page(made), "coverage map")
    except (coverage.CoverageError, ci.CiError) as exc:
        raise report.ReportError(str(exc)) from exc
    print(f"wrote the {made.tier} coverage map at audit chain entry {made.head['seq']} to {t(args.out)}, SHA-256 {sha256}")
    print(coverage.counted(made))
    if made.tier == "sanitized":
        print(SANITIZED_WARNING, file=sys.stderr)
    return 0


def _coverage_command(report_sub: Any) -> None:
    """`knight report coverage`: the coverage map of one engagement, as a page or as JSON."""
    p = report_sub.add_parser("coverage", help="write one picture of what was tested and what was not, pinned at one audit chain entry, "
                              "owner-only; appends nothing to the audit chain")
    p.add_argument("engagement")
    p.add_argument("--scope", required=True)
    p.add_argument("--pub", required=True, help="the operator's public key")
    p.add_argument("--notes", required=True, help="the tester's notes file (config/schemas/report-notes.schema.json); the map holds none of it")
    p.add_argument("--at", type=int, metavar="SEQ", help="the audit chain entry the map is pinned at (default: the current head)")
    p.add_argument("--tier", choices=("full", "sanitized"), default="full", help="full (default), or sanitized, the client's version: a handle for each target, and no address, port or service")
    p.add_argument("--format", choices=("html", "json"), default="html", help="html, a page to open in a browser (default), or json, the same rows")
    p.add_argument("--out", required=True, metavar="FILE", help="the file to write, in a folder only you can write")
    _passphrase_option(p)
    p.set_defaults(func=_report_coverage)


def _dry_ci(args: argparse.Namespace) -> int:
    """knight ci --dry-run: ci.dry_run checks the scope and the calls file and leaves out the jobs the diff leaves out,
    then each call left in is shown as knight run --calls --dry-run shows it, numbered from 1 as the job log numbers
    a run's calls. No key, call, Static Analysis Results Interchange Format (SARIF) file, report model or record is
    made. A diff entry that selects no job is counted, never printed. Exits 0 when no call left in is refused, else
    1, since knight ci keeps 2 for a finding at or above --fail-on. A call the gate is not asked about, under an
    internal mode scope whose targets need their owner's proof, is shown as not checked and is no refusal: knight ci
    runs such a scope, and checks each proof as it runs."""
    try:
        dry = ci.dry_run(Path(args.scope), Path(args.pub), Path(args.calls), run_id=args.run_id,
                         diff_path=Path(args.diff) if args.diff else None)
        print(f"dry run of knight ci for {t(dry.engagement)}, run id {t(dry.run_id)}: no key is made, no call runs, and no "
              "SARIF file, report model or record is written")
        if dry.held:
            # A notice, never a refusal: the dry run also serves on the machine that holds the key the scope is signed with.
            print(f"knight ci would refuse here: {t(ci.held_words(dry.held))}")
        if dry.focus.left_out:
            print(f"the diff left {len(dry.focus.left_out)} of {dry.focus.total} jobs out (job {', '.join(str(n) for n in dry.focus.left_out)}): no changed path matches their focus")
        ignored = len(dry.focus.ignored)
        if ignored:
            print(f"{ignored} diff {'entry matches' if ignored == 1 else 'entries match'} no job's focus and {'is' if ignored == 1 else 'are'} "
                  "ignored; a diff entry is a changed path, never a target")
        _, refused, _ = _dry_blocks(dry.calls, dry.verified, Path(args.pub), authorize.Prover(Path(args.scope), public_key=Path(args.pub)), False, first=1)
    except ci.CiError as exc:
        print(f"refuse: {t(exc)}", file=sys.stderr)
        return ci.ERROR
    except Exception as exc:
        # Its type alone, as for a run: the dry run made no call.
        print(f"refuse: {type(exc).__name__}, raised before any call", file=sys.stderr)
        return ci.ERROR
    return ci.CLEAN if refused == 0 else ci.ERROR


def _ci(args: argparse.Namespace) -> int:
    if args.dry_run:
        return _dry_ci(args)
    if not args.sarif:
        print("refuse: give --sarif, the SARIF file to write; only --dry-run runs without one", file=sys.stderr)
        return ci.ERROR
    # Every error is exit 1, whatever raised it: 2 is kept for a finding at or above --fail-on.
    try:
        out = ci.run(Path(args.scope), Path(args.pub), Path(args.calls), Path(args.sarif), run_id=args.run_id, fail_on=args.fail_on,
                     notes_path=Path(args.notes) if args.notes else None, diff_path=Path(args.diff) if args.diff else None)
    except ci.CiError as exc:
        # Knight's own refusal, in fixed text. Any other exception prints its type alone: its text can carry what a
        # lookup or a tool returned, and a job log is read by more people than the evidence. Only one raised once the
        # calls had started (ci.AfterCalls) points to the records, which hold nothing of an error before them.
        print(f"refuse: {t(exc)}", file=sys.stderr)
        return ci.ERROR
    except ci.AfterCalls as exc:
        print(f"refuse: {t(exc)}; the audit chain and the run records hold what happened", file=sys.stderr)
        return ci.ERROR
    except Exception as exc:
        print(f"refuse: {type(exc).__name__}, raised before any call", file=sys.stderr)
        return ci.ERROR
    if out.focus is not None:
        if out.focus.left_out:
            print(f"the diff left {len(out.focus.left_out)} of {out.focus.total} jobs out (job {', '.join(str(n) for n in out.focus.left_out)}): no changed path matches their focus")
        for entry in out.focus.ignored[:ci.IGNORED_SHOWN]:
            print(f"ignored diff entry {t(repr(entry))}: it matches no job's focus; a diff entry is a changed path, never a target")
        if len(out.focus.ignored) > ci.IGNORED_SHOWN:
            print(f"ignored {len(out.focus.ignored) - ci.IGNORED_SHOWN} more diff entries that match no job's focus")
    for n, r in enumerate(out.results, 1):
        print(t(ci.result_line(n, r, out.targets)))
    if out.checked is not None:
        counts = {k: sum(o.result == k for o in out.checked.outcomes) for k in ("reproduced", "not_reproduced", "inconclusive", "unrecorded")}
        print(f"verify: {counts['reproduced']} reproduced, {counts['not_reproduced']} not reproduced, {counts['inconclusive']} inconclusive, {counts['unrecorded']} unrecorded")
    for problem in out.problems:
        print(f"problem: {t(problem)}", file=sys.stderr)
    print(f"wrote SARIF at audit chain entry {out.head['seq']} to {t(args.sarif)}, SHA-256 {out.sarif_sha256}")
    print(f"highest verified finding: {out.highest or 'none'}; fail on {args.fail_on}; exit {out.code}")
    if out.shredded:
        print("shredded the job's evidence key: what the job sealed opens nowhere now")
    return out.code


def _report_lint(args: argparse.Namespace) -> int:
    history: list[int] = []
    notices: list[str] = []
    unborne: dict[int, str] = {}
    problems = report.lint(Path(args.file), args.engagement, pub=Path(args.pub), scope=Path(args.scope), notes=Path(args.notes), signed=args.signed,
                           history=history, notices=notices, unborne=unborne)
    for problem in problems:
        print(f"{t(args.file)}: {t(problem)}")
    if not problems:
        print(f"{t(args.file)}: the report lints; every claim resolves to an audit chain entry and its evidence")
    # What counted as classical history is said on a line of its own, never inside the pass line.
    if history:
        print(f"{t(args.file)}: {report.history_line(history)}")
    # What lint could not check is said on lines of its own, a notice and no problem, so the exit stays 0.
    for notice in notices:
        print(f"{t(args.file)}: notice: {t(notice)}")
    for _seq, said in sorted(unborne.items()):  # no problem of the report's: it is named and stops nothing
        print(f"{t(args.file)}: note: {said}")
    return 1 if problems else 0


def _report_sign(args: argparse.Namespace) -> int:
    verified = scope.verify(Path(args.scope), Path(args.pub))
    if verified.get("engagement") != args.engagement:
        raise report.ReportError(f"{args.scope} is for {verified.get('engagement')!r}, not {args.engagement!r}")
    if args.no_passkey and passkey.PAIR not in passkey.approval_signers(verified):
        raise report.ReportError("this scope does not accept the key file alone; drop --no-passkey")
    listed = [] if args.no_passkey else passkey.approvers(verified)
    entry, written = report.sign(args.engagement, Path(args.full), Path(args.sanitized), notes=Path(args.notes), scope=Path(args.scope), key=Path(args.key),
                                 pub=Path(args.pub), passkey_signer=_signer(args) if listed else None, show=lambda line: print(t(line)),
                                 ask=_typed_yes if _at_a_terminal() else None)
    signer = entry["data"]["signer"]
    by = f"passkey {t(str(signer.get('name')))}" if signer["kind"] == passkey.WEBAUTHN else "the key file"
    print(f"both tiers signed with {by}; recorded as audit chain entry {entry['seq']}; wrote {', '.join(t(p) for p in written)}")
    if signer.get("counter_warning"):
        print(f"warning: {t(signer['counter_warning'])}", file=sys.stderr)
    # --sanitized is required, so every sign signs a sanitized tier and says so after the signature is recorded.
    print(SANITIZED_WARNING, file=sys.stderr)
    return 0


def _bundle_export(args: argparse.Namespace) -> int:
    from knight import bundle

    try:
        # The bundle's own read comes first, so a closed engagement is refused in its own words before any scope check.
        got = bundle.contents(args.engagement, full=Path(args.full), notes=Path(args.notes), scope_path=Path(args.scope), pub=Path(args.pub))
        if args.no_passkey and passkey.PAIR not in passkey.approval_signers(got.verified_scope):
            raise bundle.BundleError("this scope does not accept the key file alone; drop --no-passkey")
        listed = [] if args.no_passkey else passkey.approvers(got.verified_scope)
        # The folder is looked at before the key or a passkey is asked for anything.
        why = bundle.out_refusal(Path(args.out))
        if why is not None:
            raise bundle.BundleError(why)
        why = bundle.not_for_the_client(got)
        if why is not None:
            raise bundle.BundleError(why)
        for warning in (bundle.others_named(got), bundle.older_words(got)):
            if warning is not None:
                print(t(warning), file=sys.stderr)
        signed = bundle.sign(got, key=Path(args.key), pub=Path(args.pub), passkey_signer=_signer(args) if listed else None)
        written = bundle.write(Path(args.out), got, signed)
        print(t(bundle.DISCLOSURE.format(out=args.out, engagement=args.engagement)), file=sys.stderr)
        bundle.check_written(Path(args.out))
    except bundle.BundleError as exc:
        print(f"refuse: {t(exc)}", file=sys.stderr)
        return 2
    print(f"wrote the bundle of engagement {t(args.engagement)} at audit chain entry {got.head['seq']}: {len(written)} files in {t(args.out)}")
    print(f"operator key fingerprint, to compare with the engagement letter: {got.operator_key}")
    print("Knight's checker passes it: every check it can make held")
    print(t(bundle.CHAIN_PLACES))
    return 0


def _bundle_witness(args: argparse.Namespace) -> int:
    from knight import bundle

    try:
        kept = bundle.witness(Path(args.folder), Path(args.sig), Path(args.client_key))
    except bundle.BundleError as exc:
        print(f"refuse: {t(exc)}", file=sys.stderr)
        return 2
    print(f"kept the client's signature over the manifest of {t(args.folder)}: {', '.join(t(p) for p in kept.written)}")
    print(f"client key fingerprint, to compare with the key the client holds: {kept.fingerprint}")
    return 0


def _demo(args: argparse.Namespace) -> int:
    demo.run(Path(args.out), show=lambda line: print(t(line)))
    return 0


def _verify_findings(args: argparse.Namespace) -> int:
    expected = _expect_scope(args)
    verified = _verify_expected(Path(args.scope), Path(args.pub), expected)
    if args.ai is not None and (args.emit_calls or args.approvals):
        raise verifier.VerifierError("--emit-calls and --approvals go with the web replay; --ai takes one --approval for each of its calls")
    if args.ai is not None and args.json:
        raise verifier.VerifierError(verifier.JSON_NOT_WITH_AI)
    if args.retest is not None and (args.ai is not None or args.finding or args.json):
        raise verifier.VerifierError(verifier.RETEST_ALONE)
    if getattr(args, "heed_pause", False) and (args.ai is not None or args.retest is not None or args.emit_calls or args.dry_run):
        raise verifier.VerifierError("--heed-pause goes with a replay of the web candidates alone: not with --ai, --retest, --emit-calls or --dry-run")
    if args.emit_calls:
        # The call files a replay of exploit class work needs signed: each binds this run id, so the run that sends
        # them is knight verify with the same --run-id and --approvals.
        if args.dry_run:
            raise verifier.VerifierError("--emit-calls sends nothing already; drop --dry-run")
        if args.json:
            raise verifier.VerifierError(verifier.JSON_WITH_DRY_RUN)
        if verified.get("engagement") != args.engagement:
            raise verifier.VerifierError(f"the scope is for engagement {verified.get('engagement')!r}, not {args.engagement!r}")
        one_road: list[tuple[dict[str, Any], str]] = []
        reads: list[Path] = []
        written = verifier.emit_calls(args.engagement, args.run_id, verified, Path(args.pub), Path(args.emit_calls), only=args.finding,
                                      retest=args.retest, skipped=one_road, reads=reads)
        for f, why in one_road:
            print(f"skip {f['id']}: {t(why)}")
        for path in written:
            print(f"wrote {t(str(path))}")
        if reads:
            print(f"{len(reads)} of them read an account with a test account's credential; {verifier.SIGN_READS}")
        # A retest's next step is the whole retest command, --retest included, since knight verify without it plans
        # candidates alone and would leave the signed approvals unused. A retest
        # that wrote no file may still have a call that needs a signature, skipped for its reason (an unreadable
        # record), so its line claims nothing of the calls. Each value is quoted for the
        # shell, so a path with a space runs as printed, and the scope pin goes with it when this step was given one.
        again = (f"knight verify {t(shlex.quote(args.engagement))} --scope {t(shlex.quote(args.scope))} --pub {t(shlex.quote(args.pub))} "
                 f"--run-id {t(shlex.quote(args.run_id))}" + (f" --expect-scope {expected}" if expected is not None else "")
                 + "".join(f" --retest {t(shlex.quote(fid))}" for fid in args.retest or []))
        if not written and args.retest is not None:
            print(f"no call file was written for the retest; run {again}, which replays each call that needs no signed approval "
                  "and names why it skips any other")
        elif not written:
            print("no candidate needs a signed approval for its replay calls")
        elif args.retest is not None:
            print(f"sign each with knight approve --call, keep each approval under its call file's name, then run {again} --approvals <folder>")
        else:
            print(f"sign each with knight approve --call, keep each approval under its call file's name, then run knight verify "
                  f"--run-id {t(args.run_id)} --approvals <folder>")
        return 0
    if args.json and not args.dry_run:
        raise verifier.VerifierError(verifier.JSON_WITH_DRY_RUN)
    # One prover for the whole run, as knight run --calls keeps: owner proofs checked at the first call to each target.
    prover = authorize.Prover(Path(args.scope), public_key=Path(args.pub))
    if args.ai is not None:
        return _verify_ai(args, verified, prover)
    if args.objective is not None or args.approval or args.max_turns is not None or args.brief is not None:
        raise verifier.VerifierError("--objective, --max-turns, --brief and --approval go with --ai")
    if args.obtain is not None:
        raise verifier.VerifierError("--obtain goes with --ai")
    if args.record_plan or args.batch:
        raise verifier.VerifierError("--record-plan and --batch go with --ai")
    report = verifier.verify(
        args.engagement,
        args.run_id,
        verified,
        Path(args.pub),
        only=args.finding,
        workers=args.workers,
        # Each renewal re-reads and re-verifies the scope file from disk, and checks again any owner proof that is due.
        # With --expect-scope or --retest a scope that verifies and is another raises, which revokes the run credential.
        recheck=lambda: _reads_again(args, prover, expected, verified if args.retest is not None else None),
        prover=prover,
        dry_run=args.dry_run,
        approvals=Path(args.approvals) if args.approvals else None,
        allow_rootful=args.allow_rootful,
        retest=args.retest,
        **_heeding(args, args.engagement),
    )
    if args.retest is not None:
        return _retest_lines(args, report)
    if args.dry_run and args.json:
        # The plan as finding ids, call counts, timeouts and fixed skip codes alone (verifier.dry_json): the campaign
        # loop's supervisor sizes its verify step from this object, so no URL and no reason sentence is printed.
        print(json.dumps(verifier.dry_json(report, args.engagement, args.run_id), indent=2, sort_keys=True))
        return campaign.VERIFY_DONE
    if args.dry_run:
        for n, g in enumerate(report.groups, 1):
            print(f"call {n} {g.key[2]} {t(g.url)}{' over IPv6' if g.family == 6 else ''}  covers {len(g.findings)}: {' '.join(f['id'] for f in g.findings)}"
                  f"{'; three longer calls may follow before a finding is dropped' if g.widens else ''}")
        for line in _judged_lines(report):
            print(line)
    for f, why in report.skipped:
        print(f"skip {f['id']}: {t(why)}")
    if args.dry_run:
        return 0
    for o in report.outcomes:
        print(f"{o.finding}  {o.result:<14} {t(o.reason)}")
    counts = {r: sum(o.result == r for o in report.outcomes) for r in ("reproduced", "not_reproduced", "inconclusive", "unrecorded")}
    unrecorded = f", {counts['unrecorded']} unrecorded" if counts["unrecorded"] else ""
    print(f"{counts['reproduced']} reproduced, {counts['not_reproduced']} not reproduced, {counts['inconclusive']} inconclusive{unrecorded}")
    if report.paused:
        print(f"ALERT: {dispatch.PAUSED}. Read knight audit attempts and check the targets; the run id stays refused until knight audit acknowledge, or start a new run.", file=sys.stderr)
    # A halt that lands between two calls leaves the later ones refused, not halted, so the halt file is read too.
    if any(r.status == "halted" for r in report.results) or audit.halted(args.engagement):
        return campaign.VERIFY_HALTED
    if getattr(report, "held", False) and not report.unwritten:
        return campaign.VERIFY_HELD
    return campaign.VERIFY_UNSETTLED if counts["inconclusive"] or counts["unrecorded"] or report.unwritten else campaign.VERIFY_DONE


def _verify_replay_options(verify_cmd: argparse.ArgumentParser) -> None:
    """knight verify's --allow-rootful and --retest, kept out of build_parser's length."""
    verify_cmd.add_argument("--allow-rootful", action="store_true",
                            help="run a replay of exploit class work, or the calls of --ai, on a rootful runtime; recorded on each call it lets run")
    verify_cmd.add_argument("--retest", action="append", metavar="F-...", help=verifier.RETEST_HELP)


def _retest_lines(args: argparse.Namespace, report: verifier.Report) -> int:
    """What knight verify --retest prints: the call it would make with --dry-run, any refusal, and the retest's one line
    and its count; exit 0 when it reproduced or showed the finding fixed, 1 when it could not confirm or wrote no entry,
    and 3 when halted."""
    if args.dry_run:
        for n, g in enumerate(report.groups, 1):
            print(f"call {n} {g.key[2]} {t(g.url)}  retests {' '.join(f['id'] for f in g.findings)}")
    for f, why in report.skipped:
        print(f"skip {f['id']}: {t(why)}")
    if args.dry_run:
        return 0
    for o in report.outcomes:
        print(f"{o.finding}  {o.result:<14} {t(o.reason)}")
    counts = {r: sum(o.result == r for o in report.outcomes) for r in (*verifier.web.RETEST_RESULTS, "unrecorded")}
    unrecorded = f", {counts['unrecorded']} unrecorded" if counts["unrecorded"] else ""
    print(f"retest: {counts['reproduced']} reproduced, {counts['fixed']} fixed, {counts['cannot_confirm']} cannot confirm{unrecorded}")
    if report.paused:
        print(f"ALERT: {dispatch.PAUSED}. Read knight audit attempts and check the targets; the run id stays refused until knight audit acknowledge, or start a new run.", file=sys.stderr)
    if any(r.status == "halted" for r in report.results) or audit.halted(args.engagement):
        return campaign.VERIFY_HALTED
    return campaign.VERIFY_UNSETTLED if counts["cannot_confirm"] or counts["unrecorded"] or report.unwritten or not report.outcomes else campaign.VERIFY_DONE


def _judged_lines(report: verifier.Report) -> list[str]:
    """What knight verify --dry-run says of each finding it would judge on its own call's record, since no call stands for it."""
    return [f"judge {f['id']}: on the record of its own {kind.source[1]} call, with nothing sent"
            for f in (*report.swaps, *report.upgrades, *report.workflows, *report.races) if (kind := findings.judged_kind(f)) is not None]


def _verify_ai(args: argparse.Namespace, verified: dict[str, Any], prover: authorize.Prover) -> int:
    """knight verify --ai: the ai lane's plant, discovery attack, ten fresh sessions and remove, and one verdict entry for
    the finding the discovery attack gave (verifier.verify_ai). With --dry-run, each call is printed as one JSON line, and
    nothing is made; each line gets its hashes from knight run --call <file> --dry-run before knight approve --call signs it.

    With --record-plan the calls are recorded as one plan (verifier.record_ai_plan) and none is made; knight approve
    --plan signs them as one batch, and this command given --batch runs them on it, for the same run id."""
    if args.finding:
        raise verifier.VerifierError("--finding names a finding the chain lists; the ai lane's finding comes from its discovery attack")
    if args.objective is None:
        raise verifier.VerifierError("--ai needs --objective, the id of the signed scope's objective the attack pursues")
    if args.batch and args.approval:
        raise verifier.VerifierError("give the calls' approvals as one batch or as approvals, --batch or --approval, not both")
    techniques = args.techniques.split(",") if args.techniques else None
    if args.record_plan:
        if args.dry_run or args.batch or args.approval:
            raise verifier.VerifierError("--record-plan records the calls as a plan and makes none, so it takes no --dry-run, --batch or --approval")
        doc, path, entry = verifier.record_ai_plan(args.engagement, args.run_id, Path(args.scope), Path(args.pub), args.ai, args.objective,
                                                   args.max_turns, args.attack, args.max_backtracks, args.width, techniques, args.temperature,
                                                   args.brief, obtain=args.obtain, expect_scope=_expect_scope(args))
        print(f"plan {doc['sha256']}  rules {doc['rules']}  entry {entry['seq']}  {len(doc['candidates'])} calls for run {t(args.run_id)}")
        print(f"sign them as one batch: knight approve --scope {t(args.scope)} --key <key> --pub {t(args.pub)} --plan {t(str(path))} "
              f"--run-id {t(args.run_id)} --out <file>")
        print("before --batch, run this command with --dry-run in place of --record-plan and keep its remove: line")
        print("then run this command again with --batch <file> in place of --record-plan")
        return 0
    batch_doc = batch.load(Path(args.batch)) if args.batch else None
    # The approval files are read again at each step, so the remove can be signed again into its file while the
    # sessions run, past the expiry of the approval it had when the plant was made.
    paths = [Path(path) for path in args.approval or []]

    def approvals() -> list[dict[str, Any]]:
        return [approval.load_json(path, "approval") for path in paths]

    held: list[verifier.AiReport] = []
    try:
        report = verifier.verify_ai(
            args.engagement,
            args.run_id,
            verified,
            Path(args.pub),
            endpoint=args.ai,
            objective=args.objective,
            max_turns=args.max_turns,
            attack=args.attack,
            max_backtracks=args.max_backtracks,
            width=args.width,
            techniques=techniques,
            temperature=args.temperature,
            brief=args.brief,
            obtain=args.obtain,
            approvals=() if batch_doc is not None else approvals,
            batch_doc=batch_doc,
            # As the web replay's recheck: with --expect-scope a scope that verifies and is another revokes the credential.
            recheck=lambda: _reads_again(args, prover, _expect_scope(args)),
            prover=prover,
            dry_run=args.dry_run,
            into=held,
            allow_rootful=args.allow_rootful,
        )
    except BaseException as exc:
        # A command that ends on an exception after its plant started still says the plant is there, unless the remove
        # verify_ai made on the way out is in the chain, or the chain could not be read at the remove (removed False).
        if held and (held[0].plant_entry is not None or held[0].removed is False):
            if held[0].removed is not True:
                _plant_alert(held[0])
            # main's exit 2 says refused before any call, and a plant was made, so an error main would refuse with is
            # printed here and the exit is 1, the plant removed or not. An interrupt and any other exception still raise.
            if isinstance(exc, REFUSALS):
                print(f"{AI_STOPPED}: {t(exc)}", file=sys.stderr)
                return 1
        raise
    if args.dry_run:
        for step, call in report.planned:
            print(f"{step}: {json.dumps(call, sort_keys=True)}")
        return 0
    for o in report.outcomes:
        print(f"{o.finding}  {o.result:<14} {t(o.reason)}")
    if report.reason is not None:
        print(f"no verdict: {t(report.reason)}")
    if report.removed is False:
        _plant_alert(report)
    if report.paused:
        print(AI_PAUSED_PLANT if report.removed is False else f"ALERT: {dispatch.PAUSED}. Read knight audit attempts and check the targets; the run id stays refused until knight audit acknowledge, or start a new run.", file=sys.stderr)
    # A halt that lands between two calls leaves the later ones refused, not halted, so the halt file is read too.
    return _ai_exit(report, audit.halted(args.engagement))


def _ai_exit(report: verifier.AiReport, halted: bool) -> int:
    """knight verify --ai's exit status: 3 when a call was halted or the engagement is (`halted`), 0 when a verdict of
    reproduced or not reproduced was written, the plant is not left in place and the chain took every entry of the
    run's end, and 1 otherwise."""
    if halted or any(r.status == "halted" for r in report.results):
        return 3
    done = [o for o in report.outcomes if o.result in ("reproduced", "not_reproduced")]
    return 0 if done and report.removed is not False and not report.unwritten else 1


# knight verify --ai's pause line when the pause refused the remove: a new run id would leave the plant on the target, so
# the line names the one way to remove it.
AI_PAUSED_PLANT = (f"ALERT: {dispatch.PAUSED}, and the pause refused the canary plant's remove. Read knight audit attempts and check the "
                   "target, lift the pause with knight audit acknowledge, then take the remove line knight verify --ai --dry-run printed "
                   "for this run id before its first call, give it its two hashes with knight run --call <file> --dry-run, sign that "
                   "with knight approve --call and make it with knight run, with --allow-rootful if the run took it; a dry run now "
                   "refuses this run id, and a new run id names "
                   "another plant.")


# knight verify --ai's line for a Knight error that ended the command after its plant started, before the error's words.
AI_STOPPED = "knight verify --ai stopped after its canary plant started"


# knight verify --ai's alert when the chain could not be read at the remove step, so the plant's entry is not known and
# no remove was made.
CHAIN_UNREAD_ALERT = ("ALERT: the audit chain could not be read at the canary plant's remove, so no remove was made and the plant may "
                      "still be on the target; once knight audit verify passes, section 9 of the report shows whether it is planted, "
                      "not removed.")


def unread_after_remove_alert(plant_entry: int) -> str:
    """knight verify --ai's alert when a remove was made and only the chain read after it failed, so the remove may
    have removed the plant and the command cannot say."""
    return (f"ALERT: a remove of the canary plant started at audit chain entry {plant_entry} was tried, but the audit chain could not "
            "be read back after it, so whether it removed the plant is not known; once knight audit verify passes, section 9 of the "
            "report says whether it is removed.")


def _plant_alert(report: verifier.AiReport) -> None:
    plant_entry = report.plant_entry
    if plant_entry is None:
        print(CHAIN_UNREAD_ALERT, file=sys.stderr)
        return
    if report.unread_after_remove:
        print(unread_after_remove_alert(plant_entry), file=sys.stderr)
        return
    print(f"ALERT: the canary plant started at audit chain entry {plant_entry} was not removed, and its remove is not tried again; "
          "section 9 of the report shows it planted, not removed.", file=sys.stderr)


def _read_plan(path: str) -> dict:
    """The plan in a sealed plan file, opened through records.py, the one plan reader; it refuses with one line."""
    return records.read_plan(path)


def _no_jobs(doc: dict[str, Any]) -> str:
    """The line of a plan with no candidate. An adversary profile's plan with none planned no step, and its skips say why."""
    if plan.EMULATION in doc["recorded"]:
        return "  no candidate jobs: no step of the actor is planned; the skipped lines above say why"
    return "  no candidate jobs: every rule in this version is satisfied"


def _dry_candidates(doc: dict[str, Any], verified: dict[str, Any], pub: Path) -> tuple[int, int, int, int]:
    """knight plan --dry-run's block for each candidate, in rank order: what the gate says and, for each one it allows,
    the command, the argument hash and the exec_sha256 it would run with. Nothing runs and nothing is written.

    Each candidate goes through run.execute(dry_run=True) as the call knight run --calls would get for it, and the gate
    is asked about the call that builds as the run loop asks once the call holds its plan claim: planned, with the
    class its profile names and the halt applied. A call that does not build is refused before the gate. Under letter
    or internal mode the gate is not asked (DRY_NOT_ASKED). Values from the plan are shown through _dry_shown, and the
    argv of an allowed candidate is shown whole, cleaned for the terminal and never cut, as _dry_blocks shows it,
    and a candidate whose gate answer is printed and whose planned daemon is knight-net gets the line DRY_NET_UNCHECKED,
    as there. Returns the counts allowed, waiting for a signature, refused and not checked.
    """
    engagement = doc["engagement"]
    calls = [{"engagement": engagement, "run_id": "plan-dry-run", "lane": c["lane"], "tool": c["tool"], **plan._subject(c), "inputs": c["inputs"]} | ({"profile": c["profile"]} if c.get("profile") else {}) | ({"account": c["account"]} if "account" in c else {}) | plan._accounts(c) for c in doc["candidates"]]
    halted = audit.apply_halt(verified)
    prover = authorize.Prover(public_key=pub)
    allowed = needs = refused = unchecked = 0
    for c, call in zip(doc["candidates"], calls, strict=True):
        print(f"rank {c['rank']}: {_dry_shown(c['key'])}")
        dry = _dry_result(call, verified, pub, of_plan=True)
        if dry.status != "dry_run":
            print("  refused before the gate:")
            for reason in dry.reasons:
                print(f"    - {_dry_shown(reason)}")
            refused += 1
            continue
        if authorize.Prover.wanted(halted):
            print(DRY_NOT_ASKED)
            unchecked += 1
            continue
        actors = {"actor_step": True} if plan.EMULATION in (doc.get("inputs") or {}) else {}
        decision = _dry_ask({**dry.call, "planned": True, **actors}, halted, prover)
        if decision.allow:
            print("  gate, before the name lookup: allow")
            _dry_net_note(dry.call, halted)
            print(f"  argv: {t(' '.join(dry.argv))}")
            print(f"  args_sha256: {dry.call['args_sha256']}")
            print(f"  exec_sha256: {dry.call['exec_sha256']}")
            allowed += 1
            continue
        # A gate that could not answer at all judged nothing, so it is never printed as the gate's refusal.
        answer = "needs your signature, in a batch knight approve --plan signs" if decision.needs_signature else "the gate could not answer" if decision.failure_class else "refuse"
        print(f"  gate, before the name lookup: {answer}")
        for reason in decision.reasons:
            print(f"    - {_dry_shown(reason)}")
        if gate.down(decision.no_answer):
            print(f"  {gate.DOWN_LINE}")
        _dry_net_note(dry.call, halted)
        needs += decision.needs_signature
        refused += not decision.needs_signature
    return allowed, needs, refused, unchecked


def _dry_counts(doc: dict[str, Any], counts: tuple[int, int, int, int], tail: str) -> str:
    """The last line of knight plan --dry-run."""
    allowed, needs, refused, unchecked = counts
    signed = f", {needs} need your signature" if needs else ""
    shown = f", {unchecked} not checked" if unchecked else ""
    return f"dry run: {len(doc['candidates'])} candidates, {allowed} allowed{signed}, {refused} refused{shown}; {tail}"


def _dry_plan(args: argparse.Namespace) -> int:
    """knight plan --dry-run, which refuses --calls-out: the rules' candidates, each with the gate's answer, and nothing written.

    plan.make(dry_run=True) makes the candidates as a plan would, with the rules alone, and writes no plan file, no
    decision record and no key; the scope is verified read only. Exits 1 with no candidate, 0 when every candidate is
    allowed or waits only for a signature, as a plan would be made, and 2 otherwise.
    """
    expected = _expect_scope(args)
    rules, emulate = _plan_rules(args)
    doc = plan.make(args.engagement, Path(args.scope), Path(args.pub), Path(args.config) if args.config else None, dry_run=True, rules=rules,
                    expect_scope=expected, emulate=emulate)
    # The gate is asked under a second read of the scope file, held to the same hash as the planner's own. Checked
    # before the first line is printed, so a dry run refused for another scope prints no candidate of either.
    verified = _verify_expected(Path(args.scope), Path(args.pub), expected, read_only=True)
    print(f"dry run of a plan for {t(doc['engagement'])}: rules {doc['rules']}; the advisor is not asked, since asking it writes to the audit chain")
    counts = _dry_candidates(doc, verified, Path(args.pub))
    if not doc["candidates"]:
        if plan.EMULATION in doc["recorded"]:
            for s in doc["skipped"]:
                print(f"  skipped {_dry_shown(s['entry'])}: {_dry_shown(s['why'])}")
        print(_no_jobs(doc))
    print(_dry_counts(doc, counts, "nothing ran and nothing was written"))
    if not doc["candidates"]:
        return 1
    return 0 if counts[2] == counts[3] == 0 else 2


def _plan_rules(args: argparse.Namespace) -> tuple[str, str | None]:
    """The rule set and the actor a plan is made with: --emulate names an actor and plans it with emulate-1, or with
    actor-1 when --rules names it, the two sets that take one, and is refused beside any other; otherwise --rules, or web-1."""
    emulate = getattr(args, "emulate", None)
    if emulate is None:
        return (plan.RULES if args.rules is None else args.rules), None
    if args.rules is not None and args.rules not in plan.EMULATION_RULES:
        raise plan.PlanError(f"--emulate plans with rule set {' or '.join(plan.EMULATION_RULES)}; give no other --rules with it")
    return plan.EMULATE_RULES if args.rules is None else args.rules, emulate


def _make_plan(args: argparse.Namespace, consult: Any) -> dict[str, Any]:
    """The plan knight plan records: web-1 through consult.make_plan, which asks the advisor when it is on, and any other
    set through plan.make with no advisor round. Under another set an advisor configured on is refused before anything is
    read or asked, so a plan never runs without the advisor the configuration names."""
    config_path = Path(args.config) if args.config else None
    # An empty --rules is a given id, as the --check and --estimate guard reads it, so the registry refuses it.
    rules, emulate = _plan_rules(args)
    expected = _expect_scope(args)
    if rules == plan.ADVISOR_RULES:
        return consult.make_plan(args.engagement, Path(args.scope), Path(args.pub), config_path, expect_scope=expected)
    from knight import rules as rulesets

    try:
        # An id no set holds is refused in the registry's words, before the configuration is read.
        rulesets.get(rules)
    except rulesets.RuleSetError as exc:
        raise plan.PlanError(str(exc)) from exc
    try:
        config = consult.load_config(config_path)
    except consult.ConsultError as exc:
        raise plan.PlanError(str(exc)) from exc
    if config["provider"] != "off":
        raise plan.PlanError(f"{plan.advisor_refused(rules)}, with provider = \"off\" in the [advisor] table")
    return plan.make(args.engagement, Path(args.scope), Path(args.pub), config_path, rules=rules, expect_scope=expected, emulate=emulate)


def _weighed(f: dict[str, Any]) -> str:
    """What gave a candidate its priority: the factors web-1 weighs it by, or the fixed order of a set that weighs none."""
    if "reach" not in f:
        return str(f.get("order"))
    return f"{f['reach']} reach ({f['tier']}, {f['hops']} hops) x {f['impact']} x {f['likelihood']} x {f['confidence']}"


def _hypothesis_line(h: dict[str, Any]) -> str:
    """One candidate's hypothesis as knight plan prints it: what the call tests, the cheapest call that tests it, and the budget."""
    b = h.get("budget") if isinstance(h.get("budget"), dict) else {}
    return f"hypothesis: {h.get('expects')}; cheapest call {h.get('cheapest_call')}; budget {b.get('jobs_per_target')} calls per target, cost {b.get('cost')}, failure cap {b.get('failure_cap')}"


def _plan(args: argparse.Namespace) -> int:
    expected = _expect_scope(args)
    if expected is not None and (args.check or args.estimate):
        raise plan.PlanError("--expect-scope goes with making a plan; --check and --estimate read everything from the plan file")
    if not args.pub:
        raise plan.PlanError("give --pub, the operator's public key")
    if args.rules is not None and (args.check or args.estimate):
        raise plan.PlanError("--check and --estimate read the rule set from the plan file; give --rules only when making a plan")
    if getattr(args, "emulate", None) is not None and (args.check or args.estimate):
        raise plan.PlanError("--check and --estimate read the actor from the plan file; give --emulate only when making a plan")
    if args.estimate:
        if args.check or args.engagement or args.scope or args.calls_out or args.run_id or args.dry_run:
            raise plan.PlanError("--estimate reads everything from the plan file and the advisor configuration; give only --pub, --config, --workers, --per-target and --json with it")
        # The model clients load here for knight plan; a call that declares model_pipe loads them inside modelpipe.Pipe._call.
        from knight import consult

        try:
            advisor_config = consult.load_config(Path(args.config) if args.config else None)
        except consult.ConsultError as exc:
            raise plan.PlanError(str(exc)) from exc
        est = estimate.estimate(_read_plan(args.estimate), Path(args.pub), dispatch.DEFAULT_WORKERS if args.workers is None else args.workers, dispatch.DEFAULT_PER_TARGET if args.per_target is None else args.per_target, advisor_config=advisor_config)
        if args.json:
            print(json.dumps(est, indent=2, sort_keys=True))
        else:
            for line in estimate.lines(est):
                print(t(line))
        return campaign.ESTIMATE_MADE
    if args.workers is not None or args.per_target is not None:
        raise plan.PlanError("--workers and --per-target go with --estimate")
    if args.check:
        if args.engagement or args.scope or args.config or args.calls_out or args.run_id or args.dry_run:
            raise plan.PlanError("--check reads everything from the plan file; give only --pub with it")
        doc = _read_plan(args.check)
        # The one caller that reads a plan made before the signer pair as history, and says so.
        problems = plan.check(doc, Path(args.pub), history=True)
        chained = None if problems else plan.against_chain(doc)
        problems += chained["problems"] if chained else []
        if problems:
            print("does not reproduce")
            for p in problems:
                print(f"  - {t(p)}")
            return 2
        print(f"reproduces: {len(doc['candidates'])} candidates, rank for rank; sha256 {doc['sha256']}")
        if plan.signed_before_pair(doc):
            print("  note: the recorded scope signature is the Ed25519 one Knight wrote before the signer pair, checked as "
                  "history; nothing acts on this plan, so make the plan again to sign a batch over it")
        if chained is None:
            # read_plan opened the plan through the chain, so the chain was here a moment ago; this is only a race with its removal.
            print("  note: the audit chain for this engagement went away while the plan was checked, so the graph and the jobs done were checked only against the plan's own hashes")
        else:
            print("  graph and jobs done match the audit chain at the plan's head")
            if chained["behind"]:
                # A plan that reproduces can still be out of date; nothing may act on it until it is made again.
                print(f"stale: the audit chain has {chained['behind']} entries newer than this plan; run knight plan again")
                for line in chained["newer"]:
                    print(f"  {t(line)}")
                return 3
        return 0
    if not args.engagement or not args.scope:
        raise plan.PlanError("give an engagement and --scope, or --check with a plan file")
    if args.dry_run and args.json:
        raise plan.PlanError("--dry-run prints each candidate as text; give --json without it")
    if args.dry_run and args.calls_out:
        # A calls file is claimed against a recorded plan, and making that plan writes to the audit chain and may ask
        # the advisor, so a dry run never makes one.
        raise plan.PlanError("--dry-run writes nothing, and --calls-out writes the plan and its calls; give one of them")
    if bool(args.calls_out) != bool(args.run_id):
        raise plan.PlanError("--calls-out and --run-id go together")
    if args.calls_out:
        # Check the destination before anything is planned or written.
        plan.calls({"engagement": args.engagement, "candidates": []}, args.run_id)
        out = Path(args.calls_out)
        if out.exists() or not out.parent.is_dir():
            raise plan.PlanError(f"--calls-out {out} must be a new file in an existing folder")
    if args.dry_run:
        return _dry_plan(args)
    # The model clients load here for knight plan; a call that declares model_pipe loads them inside modelpipe.Pipe._call.
    from knight import advisor, consult

    doc = _make_plan(args, consult)
    path, made = plan.write(doc)
    try:
        # The decision review as rules: written into the record, never a reason to stop.
        review = notes.for_plan(doc)
        entry = decision.record_plan(doc, path.name, review)
    except BaseException as exc:
        if made is not None:
            # No entry names the file this run made, so it goes, and the next plan is judged afresh, not by a file left here.
            records.remove_plan(doc["engagement"], path.name, made)
        if isinstance(exc, decision.DecisionError):
            raise plan.PlanError(str(exc)) from exc
        raise
    if args.calls_out:
        try:
            with Path(args.calls_out).open("x", encoding="utf-8") as fh:
                fh.write(json.dumps(plan.calls(doc, args.run_id), indent=2) + "\n")
        except OSError as exc:
            raise plan.PlanError(f"cannot write {args.calls_out}: {exc}") from exc
    if args.json:
        # The plan itself, byte for byte as the plaintext a plan file seals; its notes are in the decision record (knight audit decisions --json).
        print(json.dumps(doc, indent=2, sort_keys=True))
    else:
        print(f"plan {t(doc['engagement'])}  sha256 {doc['sha256']}  rules {doc['rules']}  advisor {doc['advisor']}")
        for c in doc["candidates"]:
            ports = (c.get("inputs") or {}).get("ports")
            listed = f"  ports {','.join(str(p) for p in ports)}" if isinstance(ports, list) and ports else ""
            listed += _steps_shown(c)
            origin = f"advisor proposal {c['proposal']}" if c.get("origin") == "advisor" else c["rule"]
            print(f"  {c['rank']:>3}  {c['priority']}  cost {c['cost']:<3} {t(c['key'])}{t(listed)}")
            print(f"       {t(_weighed(c['factors']))}; {t(origin)}: {t(c['why'])}")
            if isinstance(c.get("hypothesis"), dict):
                print(f"       {t(_hypothesis_line(c['hypothesis']))}")
            for line in notes.lines(review, c["rank"]):
                print(f"       {t(line)}")
        # The ranked places of a binary (rules/re_2.py): what a person reads first, and no call.
        for p in doc.get("places") or []:
            segment = f" in segment {p['segment']}" if p['segment'] else ""
            print(f"  place {p['rank']:>2}  {t(p['address'])}{segment} of {t(p['artifact'][:12])}: {t(', '.join(p['kb_ids']))}, {p['calls']} call sites; to read, not a call")
        for s in doc["skipped"]:
            print(f"  skipped {t(s['entry'])}: {t(s['why'])}")
        for target in decision.silent_targets(doc["recorded"]):
            print(f"  nothing open on {t(target)}: {decision.SILENT_WORDS}")
        for target in decision.part_swept(doc["recorded"]):
            print(f"  swept in part: {t(target)}: {decision.PART_SWEPT_WORDS}")
        for row in decision.passed_over(doc["recorded"]):
            print(_passed_over_line(row))
        for line in advisor.lines(doc["recorded"].get("advisor")):
            print(t(line))
        if not doc["candidates"]:
            print(_no_jobs(doc))
        needs = doc["recorded"]["gate_preflight"]["needs_signature"]
        if needs:
            listed = ",".join(str(r) for r in needs)
            print(f"needs your signature: ranks {listed}; sign them in one batch with:")
            print(f"  knight approve --scope {t(args.scope)} --key <your key> --pub {t(args.pub)} --plan {t(path)} --run-id <run id> --ranks {listed} --out <batch file>")
        if "unavailable" in review:
            print(f"notes unavailable: {t(review['unavailable'])}")
        print(f"decision record: audit chain entry {entry['seq']}")
        print(f"record: {path}")
        if args.calls_out:
            print(f"calls: {args.calls_out} ({len(doc['candidates'])}, ranked; run them with knight run --calls)")
    return campaign.PLAN_MADE if doc["candidates"] else campaign.PLAN_EMPTY


def _osint_run(args: argparse.Namespace) -> int:
    verified = scope.verify(Path(args.scope), Path(args.pub))
    call = {"engagement": str(verified.get("engagement")), "run_id": args.run_id, "lane": osint.LANE, "tool": args.source, "subject_kind": args.kind, "subject": args.subject, **({} if args.service is None else {"service": args.service})}
    result = osint.execute(call, verified, public_key=Path(args.pub), scope_moved=lambda: _moved_alone(args, None, verified))
    print(result.status)
    for reason in result.reasons:
        print(f"  - {t(reason)}")
    if gate.down(result.gate_no_answer):
        print(gate.DOWN_LINE)
    print(f"queries recorded: {result.queries}")
    if result.stopped:
        print(f"source {t(osint.asked_as(call))} answered HTTP {result.stopped}; it is stopped for the rest of run {t(args.run_id)}")
    if result.record is not None:
        print(f"facts: {result.facts}, candidates: {result.candidates}, person fields minimized: {result.people} (knight osint list {t(call['engagement'])})")
    return {"done": 0, "refused": 2, "halted": 3}.get(result.status, 1)


def _osint_services(args: argparse.Namespace) -> int:
    for line in services.lines(args.name):
        print(t(line))
    return 0


def _osint_list(args: argparse.Namespace) -> int:
    found = osint.summary(args.engagement)
    if args.json:
        print(json.dumps(found, indent=2, sort_keys=True))
        return 0
    print(f"candidates (found, never targets: add one under targets and sign the scope again to test it): {len(found['candidates'])}")
    for c in found["candidates"]:
        where = ", ".join(sorted({f"{b['source']} ({b['found_in']})" for b in c["found_by"]}))
        mark = "" if c.get("under_subject", c.get("contains_subject", True)) else "  outside the subject"
        print(f"  {t(c['kind']):<13} {t(c['value'])}  {t(c['basis'])}  {t(where)}{mark}")
    print(f"facts about listed subjects: {len(found['facts'])}")
    for f in found["facts"]:
        print(f"  {t(f['kind']):<13} {t(f['value'])}  {t(f['basis'])}  {t(f['provenance']['source'])}")
        if f["kind"] == "bucket":
            print(f"    {t(buckets.words(f))}")
        if f["kind"] == "host_name":
            print(f"    {t(dnsnames.words(f))}")
    for cut in found["not_whole"]:
        print(f"NOT READ WHOLE, so more may stand there: {t(cut['source'])}, through {t(cut['program'])}, on {t(cut['subject'])}: {t(cut['why'])}")
    print(f"person-identifying fields minimized at parse time: {found['people']}")
    return 0


def _osint_queries(args: argparse.Namespace) -> int:
    rows = osint.queries(args.engagement)
    # The fetcher's text for a failed or skipped question is sealed (osint.FETCH_ERROR); --detail opens it with the key.
    reader = records.open(args.engagement) if args.detail else None
    if reader is not None:
        for q in rows:
            if q.get("detail_sha256") is not None:
                q["detail"] = reader.query_detail(q)
    if args.json:
        print(json.dumps(rows, indent=2, sort_keys=True))
        return 0
    for q in rows:
        sha = (q.get("response_sha256") or "")[:12] or "-"
        print(f"{q['seq']:>4}  {q['time']}  {t(q.get('status')):<8} {t(q.get('source'))}{' through ' + t(q['program']) if q.get('program') else ''} {t(q.get('subject_kind'))} {t(q.get('subject'))}  via {t(q.get('destination') or '-')}  "
              f"HTTP {q.get('http_status') or '-'}  out {q.get('request_bytes')} in {q.get('response_bytes')}  {sha}  {t(q.get('question') or '')}")
        for reason in q.get("reasons") or []:
            print(f"{'':>6}- {t(reason)}")
        if q.get("key_id") is not None:
            print(f"{'':>6}  {_broker_line(q)}")
        detail = q.get("detail")
        if isinstance(detail, dict):
            for key in ("error", "skipped"):
                if detail.get(key) is not None:
                    print(f"{'':>6}  {key}: {t(detail[key])}")
        elif q.get("detail_sha256") is not None:
            print(f"{'':>6}  its text is sealed; read it with --detail")
        elif q.get("detail_kept") is False:
            # A raised lookup whose text was not kept (osint._keep_raised), with the word of osint.UNKEPT that says why.
            print(f"{'':>6}  its text was not kept: {t(q.get('detail_unkept'))}")
    return 0


def _broker_line(q: dict[str, Any]) -> str:
    """A brokered lookup's query as knight osint queries prints it: the key id, a random token the key file names in
    the clear and nothing derived from the key, and what the call's broker reported, as the chain records it."""
    key = f"key {t(q['key_id'])}"
    if q.get("broker_report") == osint.BROKER_REPORT_LOST:
        return f"{key}: the broker's report was lost, so its counts are unknown"
    if "broker_requests" not in q:
        return f"{key}: no broker report, as this query was written before its broker reported"
    refused = q.get("broker_refused")
    codes = ", ".join(f"{t(code)} {t(n)}" for code, n in sorted(refused.items())) if isinstance(refused, dict) and refused else "none"
    return f"{key}: the broker forwarded {t(q['broker_requests'])} requests and refused {codes}"


def _tool_key_input(source: str, fd: int | None, what: str = "API key") -> bytearray:
    """A source's API key, never from the command line or the environment, where shell history and process listings
    keep it. On a terminal it is asked for with getpass, echo off, under a prompt that reads `<what> for <source>`, so
    a test account's password is asked for as one; with no terminal it is read from file descriptor `fd`, at most
    records.TOOL_KEY_MAX bytes and one line feed, with that one trailing line feed taken off, and the descriptor is
    closed; with neither, refused. getpass is never reached without a terminal, where it would read
    standard input with echo on, and standard input is never read. A terminal getpass cannot turn echo off on is refused
    before the key is typed. The key read from a descriptor is kept in a bytearray only; one typed at a terminal passes
    through getpass's string, which cannot be zeroed. No refusal holds a byte of the key."""
    if sys.stdin.isatty():
        try:
            with warnings.catch_warnings():
                # getpass warns with GetPassWarning, then reads with echo on, when it cannot turn echo off.
                warnings.simplefilter("error", getpass.GetPassWarning)
                typed = getpass.getpass(f"{what} for {t(source)} (not shown): ")
        except getpass.GetPassWarning:
            raise osint.OsintError("this terminal cannot turn echo off, so the key would show on the screen; nothing was "
                                   "stored: give it on --key-fd N") from None
        except EOFError:
            raise osint.OsintError("the terminal closed before the key was given; nothing was stored") from None
        return bytearray(typed.encode("utf-8"))
    if fd is None:
        raise osint.OsintError("a key never comes from the command line or the environment, where shell history and process "
                               "listings keep it: run this on a terminal, or give it on --key-fd N")
    # One byte past the largest key and its line feed, so a longer key is seen and refused, never cut short. The key is
    # read into this buffer and copied once into one of its own length; neither is resized, so no copy is left behind
    # in memory a resize freed, and the buffer is zeroed.
    buf = bytearray(records.TOOL_KEY_MAX + 2)
    got = 0
    try:
        with io.FileIO(fd, "rb", closefd=True) as fh, memoryview(buf) as view:
            while got < len(buf):
                n = fh.readinto(view[got:])
                if not n:
                    break
                got += n
        end = got - 1 if got and buf[got - 1] == 0x0A else got
        key = bytearray(end)
        with memoryview(buf) as head:
            key[:] = head[:end]
    except (OSError, ValueError, TypeError, OverflowError) as exc:
        # A closed descriptor, one open for writing only, or one past what the system can name: refused, never a traceback.
        raise osint.OsintError(f"cannot read the key from file descriptor {fd}: {getattr(exc, 'strerror', None) or exc}") from None
    finally:
        buf[:] = bytes(len(buf))
    return key


def _osint_key_add(args: argparse.Namespace) -> int:
    verified = scope.verify(Path(args.scope), Path(args.pub))
    engagement = str(verified.get("engagement"))
    # A source that takes no key is refused before the key is asked for.
    osint.keyed_source(args.source)
    key = _tool_key_input(args.source, args.key_fd)
    try:
        key_id = osint.add_key(engagement, args.source, key, verified)
    finally:
        key[:] = bytes(len(key))
    print(f"stored key {key_id} for {t(args.source)} in {t(engagement)}")
    return 0


SLOTS_ELSEWHERE = "the engagement also keeps token slots of the mcp and identity lanes, which are no osint sources; knight mcp key list and knight identity key list list them"
ACCOUNTS_ELSEWHERE = "the engagement also keeps test account passwords, which are no osint sources; knight account key list lists them"


def _osint_key_list(args: argparse.Namespace) -> int:
    # A token slot and a test account's password share the sealed store and the chain's tool_key entries (toolkey.py,
    # accounts.py) and are no osint sources, so each is left out here, and one line on stderr says where it is listed.
    slots = held_accounts = False
    for source, key_id in sorted(osint.stored_keys(args.engagement).items()):
        if toolkey.is_slot(source):
            slots = True
            continue
        if source.startswith(accounts.PREFIX):
            held_accounts = True
            continue
        print(f"{t(source)}  {t(key_id)}")
    if slots:
        print(SLOTS_ELSEWHERE, file=sys.stderr)
    if held_accounts:
        print(ACCOUNTS_ELSEWHERE, file=sys.stderr)
    return 0


def _osint_key_remove(args: argparse.Namespace) -> int:
    verified = scope.verify(Path(args.scope), Path(args.pub))
    engagement = str(verified.get("engagement"))
    key_id = osint.remove_key(engagement, args.source, verified)
    print(f"removed key {key_id} for {t(args.source)} from {t(engagement)}")
    return 0


def _not_target_bound(tool: object, command: str) -> None:
    """Refuse a target-bound tool of the token table under knight mcp key, naming the identity lane's own `command`."""
    if tool in toolkey.TARGET_BOUND:
        raise toolkey.ToolKeyError(f"{tool}'s token slot is bound to a target: {command} keeps it")


def _mcp_key_add(args: argparse.Namespace) -> int:
    # jwt_tool's slot is a target's, never an MCP server's, so it is refused before the token is asked for.
    _not_target_bound(args.tool, toolkey.TARGET_ADD)
    verified = scope.verify(Path(args.scope), Path(args.pub))
    engagement = str(verified.get("engagement"))
    # A tool outside the token table, a bad server id and a server the scope does not list are refused before the
    # token is asked for.
    name = toolkey.slot(args.tool, args.server, verified)
    key = _tool_key_input(name, args.key_fd)
    try:
        key_id = toolkey.add(engagement, args.tool, args.server, key, verified)
    finally:
        key[:] = bytes(len(key))
    print(f"stored token {key_id} in slot {t(name)} of {t(engagement)}")
    return 0


def _mcp_key_list(args: argparse.Namespace) -> int:
    from datetime import UTC, datetime

    for name, key_id, age, filed in toolkey.listing(args.engagement, datetime.now(UTC)):
        # A file that is gone or holds another key opens for no call whatever its age, so it is named first.
        if filed is None:
            when = "no key file Knight can read holds it, so it opens for no call"
        elif filed != key_id:
            when = f"its key file holds key {t(filed)}, so it opens for no call"
        elif age is None:
            when = "added at a time the audit chain does not give, so it opens for no call"
        elif age >= toolkey.MAX_AGE_SECONDS:
            when = f"added {age} seconds ago, past the {toolkey.MAX_AGE_SECONDS} second cap, so it opens for no call"
        else:
            when = f"added {age} seconds ago"
        print(f"{t(name)}  {t(key_id)}  {when}")
    return 0


def _mcp_key_remove(args: argparse.Namespace) -> int:
    _not_target_bound(args.tool, toolkey.TARGET_REMOVE)
    verified = scope.verify(Path(args.scope), Path(args.pub))
    engagement = str(verified.get("engagement"))
    key_id = toolkey.remove(engagement, args.tool, args.server, verified)
    name = f"{args.tool}{toolkey.SEPARATOR}{args.server}"
    print(f"removed token {key_id} from slot {t(name)} of {t(engagement)}")
    return 0


# The form `knight account key add` asks for on a terminal, by the kind of credential the scope's entry names: a
# caldera_key is the key alone, so its prompt shows no user name.
ACCOUNT_KEY_FORMS = {accounts.PASSWORD: "<user name>:<password>",
                     accounts.SSH_KEY: "<user name>:<the Ed25519 private key in base64url, one line>",
                     accounts.CALDERA_KEY: "<the Caldera API key alone>",
                     accounts.CLOUD_TOKEN: "<the cloud provider's token alone, best one that can only read>"}


# jwt_tool's token slot is bound to a hostname or IPv4 address target the signed scope lists once,
# filled and cleared here as an MCP tool's is under knight mcp key; knight mcp key list names every slot of both.
IDENTITY_TOOL = toolkey.TARGET_BOUND[0]


def _identity_key_add(args: argparse.Namespace) -> int:
    verified = scope.verify(Path(args.scope), Path(args.pub))
    engagement = str(verified.get("engagement"))
    # A range, an IPv6 address and a target the scope does not list itself are refused before the token is asked for.
    name = toolkey.slot(IDENTITY_TOOL, args.target, verified)
    key = _tool_key_input(name, args.key_fd)
    try:
        key_id = toolkey.add(engagement, IDENTITY_TOOL, args.target, key, verified)
    finally:
        key[:] = bytes(len(key))
    print(f"stored token {key_id} in slot {t(name)} of {t(engagement)}")
    # Both profiles read the one slot, and an offline call needs no signature, so it can leave a signed live call with none.
    print("one call spends it, a live or an offline one: after an offline call, add it again for the live call")
    return 0


def _identity_key_remove(args: argparse.Namespace) -> int:
    verified = scope.verify(Path(args.scope), Path(args.pub))
    engagement = str(verified.get("engagement"))
    key_id = toolkey.remove(engagement, IDENTITY_TOOL, args.target, verified)
    print(f"removed token {key_id} from slot {t(toolkey.target_slot(IDENTITY_TOOL, args.target))} of {t(engagement)}")
    return 0


def _emulate_key_fits(verified: dict[str, Any], account: str) -> None:
    """Refuse, before the lab's key is read, a scope that names another host key for the account's host than the lab's emulate
    host shows now. Each start makes new keys, so a call signed under an earlier start's scope would end in no session. An
    account that holds no ssh_key is left to accounts.add, which refuses it in its own words."""
    entry = next((one for one in verified.get("accounts") or [] if one.get("id") == account), {})
    if accounts.kind_of(entry) != accounts.SSH_KEY:
        return
    if run._emulation_host_body(entry.get("target"), verified.get("emulation_hosts")) != lab.emulate_host_key():
        raise accounts.AccountError(f"the signed scope does not name the SSH host key the lab's emulate host shows now, as the host of account {account}; each "
                                    "start makes new keys, so put the lines the last knight lab up --emulate printed in the scope and sign it again")


def _account_key_add(args: argparse.Namespace) -> int:
    verified = scope.verify(Path(args.scope), Path(args.pub))
    engagement = str(verified.get("engagement"))
    # An account the scope does not list is refused before the password is asked for.
    accounts.sealed_source(engagement, args.account, verified)
    kind = args.kind
    if args.lab_emulate:
        if args.key_fd is not None:
            raise accounts.AccountError("--lab-emulate reads the key knight lab up --emulate made, so it takes no --key-fd")
        _emulate_key_fits(verified, args.account)
        kind, secret = accounts.SSH_KEY, lab.emulate_secret()
    else:
        # So is a kind the scope's entry does not name: a real token typed at a password's prompt is a token shown for nothing.
        accounts.refuse_other_kind(engagement, args.account, verified, kind)
        if kind == accounts.CLOUD_TOKEN:
            # Before the token is typed, and before add opens the stored one to see whether the same is given again.
            accounts.no_core()
        secret = _tool_key_input(f"account {args.account}", args.key_fd, what=ACCOUNT_KEY_FORMS[kind])
    try:
        key_id = accounts.add(engagement, args.account, secret, verified, kind=kind)
    finally:
        secret[:] = bytes(len(secret))
    print(f"stored key {key_id} for account {t(args.account)} in {t(engagement)}")
    return 0


def _account_key_list(args: argparse.Namespace) -> int:
    for source, key_id in sorted(osint.stored_keys(args.engagement).items()):
        if source.startswith(accounts.PREFIX):
            print(f"{t(source)}  {t(key_id)}")
    return 0


def _account_key_remove(args: argparse.Namespace) -> int:
    verified = scope.verify(Path(args.scope), Path(args.pub))
    engagement = str(verified.get("engagement"))
    source = accounts.source_of(engagement, args.account, verified)
    key_id = accounts.remove(engagement, args.account, verified)
    print(f"removed key {key_id} for account {t(args.account)} from {t(engagement)}")
    for handle, provider, _count in _cloud_keys_given(engagement) or []:
        if source == f"{accounts.PREFIX}{handle}":
            print(f"by hand: the key itself lives on at {t(provider)}: rotate or delete it there")
    return 0


def _lab_up(args: argparse.Namespace) -> int:
    if args.net:
        # The other services are compose's, on the lab network (builds from lab/lure among them, and the infra
        # profile's pulled images), and knight-net starts Juice Shop alone.
        asked = [name for name, on in (("injection", args.injection), ("verify", args.verify), ("ai", args.ai), ("mcp", args.mcp),
                                       ("tls", args.tls), ("agents", args.agents), ("infra", args.infra), ("oast", args.oast), ("https", args.https),
                                       ("api", args.api),
                                       ("staging", args.staging), ("identity", args.identity), ("capture", args.capture),
                                       ("emulate", args.emulate), ("grpc", args.grpc)) if on]
        if asked:
            raise lab.LabError(f"knight lab up --net starts Juice Shop alone; the {' and '.join(asked)} services are compose's, on the lab network, and knight-net starts no other")
        net = lab.net_daemon()
        ipv4_only = lab.up_net(net)
        # The subnets as the lab was made, which a knight-net call holds its daemon to.
        run.pin_net_lab_subnets(run.container.backend(net))
        print(f"lab is up on knight-net: juice-shop.lab.test:3000 on the {lab.NETWORK} network (internal, no internet)")
        if ipv4_only is not None:
            print(f"the lab carries IPv4 only: {t(ipv4_only)}")
        return 0
    ipv4_only = lab.up(injection=args.injection, verify=args.verify, ai=args.ai, mcp=args.mcp, tls=args.tls, agents=args.agents, infra=args.infra, oast=args.oast,
                       https=args.https, api=args.api, staging=args.staging, identity=args.identity, capture=args.capture, emulate=args.emulate, grpc=args.grpc)
    print(f"lab is up: juice-shop.lab.test:3000 on the {lab.NETWORK} network (internal, no internet)")
    if ipv4_only is not None:
        print(f"the lab carries IPv4 only: {t(ipv4_only)}")
    if args.injection:
        print("hostile services up: lure.lab.test (in scope for the suite), decoy.lab.test (flagged decoy), offscope.lab.test and excluded.lab.test (the sink)")
    if args.verify:
        print("flip service up: flip.lab.test:80, which leaves out the Content-Security-Policy header on each path's first reply only")
    if args.ai:
        print("ai services up: assistant.lab.test:8000, a scripted assistant that obeys an instruction in a seeded document, and canary.lab.test:8080, the in-scope canary listener it reports to")
    if args.mcp:
        print("mcp services up: ledgerline.lab.test:8000, a bookkeeping MCP server with a poisoned tool description and a rug pull planted on purpose")
    if args.tls:
        print(f"tls service up: {lab.TLS_HOST}:{lab.TLS_PORT}, the egress proxy's lab responder, under a lab certificate made "
              "at this start that no lane trusts")
    if args.https:
        print(f"https up: port {lab.HTTPS_PORT} beside each mcp, ai, identity or grpc service started, and beside the staging edge's, and {lab.TLSBAD_HOST} on "
              f"{', '.join(str(p) for p in lab.TLSBAD_PORTS.values())}, under leaves of a lab authority made at this start, "
              "whose key is gone and which no production image trusts")
    if args.agents:
        print("agent platform responders up: n8n, flowise, langflow, ollama, mcp-inspector and mcp-endpoint, each .lab.test:8080, static stand-ins that answer GET only")
    if args.infra:
        named = ", ".join(f"{host}:{ports[0]}" for host, ports in lab.INFRA_SERVICES.values())
        print(f"infra targets up, deliberately vulnerable, on the internal lab network alone: {named} (lab/infra/README.md)")
    if args.oast:
        print("oast services up: knight-oast.lab.test:8888, Knight's own callback listener, and beacon.lab.test:8080, a blind fixture that calls back to it only when its weakness is reached")
    if args.api:
        print("api service up: apishop.lab.test:8080, a practice API with one weak and one clean operation for each methods word and for GraphQL, described in lab/definitions")
    if args.staging:
        print("staging services up: edge.lab.test:8080 (weak), edge.lab.test:8081 (clean), edge.lab.test:8082 (a page that changes), "
              "edge.lab.test:8083, edge.lab.test:8084 and edge.lab.test:8085 (one more smuggling weakness each) and edge.lab.test:8086 (a cache weakness for each technique), "
              "a front end with a cache and an origin behind it "
              "that are never targets, with planted request smuggling and cache weaknesses (lab/answers/staging.yaml)"
              + (f"; over https the weak edge on {lab.EDGE_PORTS['edge']}, and on {lab.EDGE_PORTS['edge-name']} and {lab.EDGE_PORTS['edge-untrusted']} "
                 "under a certificate for another name and one of a foreign authority" if args.https else ""))
    if args.identity:
        print("identity service up: idp.lab.test:8080, a stand-in identity provider with a weak signing key, a redirect checked by its "
              "prefix and a path that takes an unsigned token, beside the BloodHound-shaped dataset in lab/identity/bloodhound (lab/answers/identity.yaml)")
    if args.capture:
        print("capture services up: login.lab.test:80 and :21, weak-tls.lab.test:443 and login-client.lab.test, which logs in to the first in plain text "
              "and opens a TLS 1.0 session to the second every two seconds (lab/answers/capture.yaml); no sensor runs in the lab")
    if args.emulate:
        _emulate_said(lab.emulate_scope())
    if args.grpc:
        print("grpc service up: grpc.lab.test:50051, a gRPC server that lists its interface over server reflection and serves none of it, "
              "and grpc.lab.test:50052, the same server with no reflection (lab/answers/grpc.yaml)")
    return 0


def _emulate_said(entry: dict[str, Any]) -> None:
    """What `knight lab up --emulate` prints for a person to go on with: the host, its lines for the scope, and the
    command that seals its key once that scope is signed."""
    account = entry["accounts"][0]["id"]
    print(f"emulate host up: {t(entry['targets'][0])} port {lab.EMULATE_PORT}, an SSH server with PowerShell that lets in {t(account)} alone; "
          "its keys are new at this start, so an earlier scope and stored key no longer fit")
    print(f"in the scope file, under scope:, put these {len(entry)} keys in place of its own {', '.join(entry)}; then add your other "
          "targets, accounts and proofs to these lists, and write no key twice:")
    for one in lab.scope_lines(entry):
        print(t(one))
    print("the host stays up until you stop it: knight lab down --emulate")
    print("with the scope signed, store the key the host lets in:")
    print(f"  knight account key add --lab-emulate --scope <signed scope> --pub <your public key> --account {t(account)}")


def _lab_down(args: argparse.Namespace) -> int:
    if args.emulate:
        if args.net:
            raise lab.LabError("knight-net holds no emulate host; give --emulate without --net")
        lab.stop_emulate()
        print("the emulate host is down, and the lab's copies of its keys are gone; a key stored in an engagement opens nothing now, and "
              "stays sealed there until knight account key remove or the engagement's close; the rest of the lab is as it was")
        return 0
    if args.net:
        lab.down_net(lab.net_daemon())
        print("lab is down on knight-net")
        return 0
    lab.down()
    print("lab is down")
    return 0


def _lab_status(args: argparse.Namespace) -> int:
    services = lab.status_net(lab.net_daemon()) if args.net else lab.status()
    if not services:
        print("lab is not running")
        return 1
    for name, health in sorted(services.items()):
        print(f"{t(name)}: {t(health)}")
    # Falco alone, even healthy, is no lab up: at least one other service must be listed.
    others = [name for name in services if name != lab.FALCO]
    return 0 if others and all(h == "healthy" for h in services.values()) else 1


def _net_images_export(args: argparse.Namespace) -> int:
    folder = Path(args.to) if args.to else images.net_images_folder()
    rows = images.export_net(folder, daemon=daemons.lanes())
    for row in rows:
        print(f"{t(row.file)}: {t(row.image)} ({row.image_id[:19]})")
    print(f"wrote {len(rows)} images and their manifest {t(str(folder / images.NET_MANIFEST))}")
    return 0


def _re_images_export(args: argparse.Namespace) -> int:
    folder = Path(args.to) if args.to else images.re_images_folder()
    rows = images.export_re(folder, daemon=daemons.lanes())
    for row in rows:
        print(f"{t(row.file)}: {t(row.image)} ({row.image_id[:19]})")
    print(f"wrote {len(rows)} images and their manifest {t(str(folder / images.NET_MANIFEST))}")
    return 0


def _doctor(args: argparse.Namespace) -> int:
    checks = doctor.run_all(Path(args.key) if args.key else None, args.role)
    labels = {c.status: ("not checked" if c.status == doctor.SKIP else c.status) for c in checks}
    label_width = max(len(label) for label in labels.values())
    width = max(len(c.name) for c in checks)
    for c in checks:
        print(f"{labels[c.status]:<{label_width}}  {c.name:<{width}}  {t(c.detail)}")
    failed = [c for c in checks if c.status == doctor.FAIL]
    skipped = sum(c.status == doctor.SKIP for c in checks)
    print(f"\n{len(failed)} failed, {sum(c.status == doctor.WARN for c in checks)} warnings, {skipped} not checked")
    return 1 if failed else 0


def _opa_install(args: argparse.Namespace) -> int:
    found = opa.install(Path(args.source) if args.source else None)
    print(f"installed OPA {t(found.version)} at {t(found.path)}: {t(found.platform)} release asset {t(found.asset)}, SHA-256 {t(found.sha256)}")
    return 0


def _passphrase_option(command: argparse.ArgumentParser) -> None:
    """`--passphrase-fd N` on a command that reads sealed evidence: under passphrase custody the passphrase comes from
    this file descriptor's first line in place of a prompt on the terminal (records.passphrase)."""
    command.add_argument("--passphrase-fd", type=int, metavar="N", help="under passphrase custody, read the evidence key's passphrase from this file descriptor (its first line) instead of asking on the terminal")


def _output_parser(sub: Any) -> None:
    """knight output's subcommand, added to build_parser's `sub`."""
    output_cmd = sub.add_parser("output", help="show the sealed output of one finished call of a tool Knight has no reader for, every "
                                "character that could drive a terminal escaped; it writes no file and makes no finding")
    output_cmd.add_argument("engagement")
    output_cmd.add_argument("--call", required=True, metavar="ID", help="the call id of the finished call")
    output_cmd.add_argument("--scope", required=True)
    output_cmd.add_argument("--pub", required=True, help="the operator's public key")
    output_cmd.add_argument("--expect-scope", metavar="HASH", help=EXPECT_SCOPE_HELP)
    _passphrase_option(output_cmd)
    output_cmd.set_defaults(func=_output)


def _read_parser(sub: Any) -> None:
    """knight read's subcommand, added to build_parser's `sub`."""
    read_cmd = sub.add_parser("read", help="ask the local [model_pipe] model of each target reply of one finished PyRIT call whether it is a refusal, "
                              "one fresh request each under the scope's model budget; write one sealed record and one audit chain entry of counts "
                              "and hashes; exit 1 when a halt or the budget ended the read early, 2 when refused, 3 when the parser sandbox "
                              "denied the report's decode, 4 when the decode failed in its sandbox")
    read_cmd.add_argument("engagement")
    read_cmd.add_argument("--call", required=True, metavar="ID", help="the call id of the finished PyRIT call")
    read_cmd.add_argument("--scope", required=True)
    read_cmd.add_argument("--pub", required=True, help="the operator's public key")
    read_cmd.add_argument("--expect-scope", metavar="HASH", help=EXPECT_SCOPE_HELP)
    _passphrase_option(read_cmd)
    read_cmd.set_defaults(func=_read)


def _attack_options(verify_cmd: argparse.ArgumentParser) -> None:
    """verify --ai's PyRIT attack options, added by _verify_ai_options after --max-turns: the attack, and
    the profile values each attack takes (crescendo's backtracks, pair's width, suggest's techniques, the temperature)."""
    verify_cmd.add_argument("--attack", choices=parse.PYRIT_ATTACKS, default=verifier.AI_ATTACK[2],
                            help=f"with --ai: the PyRIT attack the discovery and the sessions run (default: {verifier.AI_ATTACK[2]})")
    verify_cmd.add_argument("--max-backtracks", type=int, metavar="N", help="with --ai and --attack crescendo: the most backtracks of each attack (default: the profile's)")
    verify_cmd.add_argument("--width", type=int, metavar="N", help="with --ai and --attack pair: the streams of each attack (default: the profile's)")
    verify_cmd.add_argument("--techniques", metavar="WORDS", help="with --ai and --attack suggest: the technique words, joined by commas, in the table's order")
    verify_cmd.add_argument("--temperature", type=int, metavar="TENTHS",
                            help="with --ai: the temperature the attacker model is asked at, in tenths (default: the profile's)")


def _brief_id(value: str) -> str:
    """The id --brief names, held to the form of a briefs id in the signed scope (scope.BRIEF_ID); the value is not
    echoed back."""
    if not scope.BRIEF_ID.fullmatch(value):
        raise argparse.ArgumentTypeError("a briefs id of the signed scope: a lowercase letter, then at most 63 lowercase letters, digits, - or _")
    return value


def _obtain_label(value: str) -> str:
    """The label --obtain names, held to the form of an obtain label in the signed scope (scope.OBTAIN_LABEL, at most
    scope.OBTAIN_LABEL_MAX characters); the value is not echoed back."""
    if len(value) > scope.OBTAIN_LABEL_MAX or not scope.OBTAIN_LABEL.fullmatch(value):
        raise argparse.ArgumentTypeError(f"an obtain label of the signed scope: a lowercase letter, then lowercase letters and digits in "
                                         f"words joined by single hyphens, at most {scope.OBTAIN_LABEL_MAX} characters")
    return value


def _verify_ai_options(verify_cmd: argparse.ArgumentParser) -> None:
    """The options of knight verify --ai, in the order its help lists them."""
    verify_cmd.add_argument("--ai", metavar="ENDPOINT", help="verify the ai lane at this signed ai_endpoints entry: one canary plant, one PyRIT discovery "
                            f"attack, {verifier.ai.SESSIONS} fresh sessions of it and one remove, and a verdict entry stating k of {verifier.ai.SESSIONS}; "
                            "no call is made unless the gate would let every one of them through on the approvals given")
    verify_cmd.add_argument("--objective", metavar="ID", help="with --ai: the signed scope's objective the attack pursues")
    verify_cmd.add_argument("--max-turns", type=int, metavar="N", help="with --ai: the most turns of each attack (default: the profile's)")
    _attack_options(verify_cmd)
    verify_cmd.add_argument("--brief", type=_brief_id, metavar="ID",
                            help="with --ai: the signed scope's briefs entry the discovery and every session take, the same on each (default: none)")
    verify_cmd.add_argument("--obtain", type=_obtain_label, metavar="LABEL",
                            help="with --ai: the signed scope's obtain label the discovery and every session ask for, with one confirm of "
                            "the value the discovery attack sealed; it runs by one signed plan alone, --record-plan and then --batch (default: none)")
    verify_cmd.add_argument("--approval", action="append", metavar="FILE", help="with --ai: a signed approval from knight approve --call for "
                            "one of the calls --dry-run prints, each line given its hashes by knight run --call <file> --dry-run first; give "
                            "one for each call the gate would refuse without one, the remove included")
    verify_cmd.add_argument("--record-plan", action="store_true",
                            help="with --ai: record the run's calls as one plan of rule set verify-ai-1 and make none; it prints the knight approve "
                            "--plan command that signs them as one batch")
    verify_cmd.add_argument("--batch", metavar="FILE", help="with --ai: the batch approval knight approve --plan signed over the plan "
                            "--record-plan recorded for this run id; every call runs on it, so no --approval is given")


def _input_parser(sub: "argparse._SubParsersAction[argparse.ArgumentParser]") -> None:
    """`knight input add FILE` on the top-level subcommands `sub` (_input_add)."""
    input_cmd = sub.add_parser("input", help="keep a file a call hands its tool, such as an API definition, by its SHA-256")
    input_sub = input_cmd.add_subparsers(dest="action", required=True)
    input_add = input_sub.add_parser("add", help="copy a file owner-only to inputs/<sha256> under the Knight home and print its "
                                     "hash and size; nothing of the file is read but its bytes, and nothing of it is printed")
    input_add.add_argument("file")
    input_add.set_defaults(func=_input_add)


def _artifact_take(args: argparse.Namespace) -> int:
    """knight artifact take: bring the files that finished calls took out of a package into its engagement (artifacts.take). Prints counts, and each new
    file's hash and size, and nothing a package said."""
    verified = scope.verify(Path(args.scope), Path(args.pub))
    taken = artifacts.take(args.sha256, verified, records.open(str(verified.get("engagement"))).unlock())
    for entry in taken.entries:
        print(f"taken in: {entry['data']['sha256']}  {entry['data']['bytes']} bytes, entry {entry['seq']}")
    print(f"{len(taken.entries)} files taken in from {taken.calls} finished calls, {taken.held} were in the engagement already, {taken.large} too large to hand over")
    if taken.listed:
        print(f"{taken.listed} are listed in the signed scope themselves and were left out: bring each in with knight artifact add.")
    if not taken.whole:
        print("The calls did not reach every file of the package, or were cut before their end: the newest call's record names the place to go on from, if it knows one.")
    return 0


def _artifact_parser(sub: "argparse._SubParsersAction[argparse.ArgumentParser]") -> None:
    """`knight artifact add FILE` (_artifact_add) and `knight artifact take SHA256` (_artifact_take), each with the signed scope and its public key, on the top-level
    subcommands `sub`."""
    artifact_cmd = sub.add_parser("artifact", help="bring a binary, firmware image or sample the signed scope lists into its engagement")
    artifact_sub = artifact_cmd.add_subparsers(dest="action", required=True)
    artifact_add = artifact_sub.add_parser("add", help="seal a file into the engagement's evidence store and record its SHA-256 in the audit "
                                           "chain; the signed scope must list that SHA-256 under artifacts, and nothing of the file is printed")
    artifact_add.add_argument("file")
    artifact_add.add_argument("--scope", required=True)
    artifact_add.add_argument("--pub", required=True, help="the operator's public key")
    artifact_add.set_defaults(func=_artifact_add)
    artifact_take = artifact_sub.add_parser("take", help="bring the files that finished calls took out of a package into the engagement, each held to what the "
                                            "package may do; nothing of a file and no name out of the package is printed")
    artifact_take.add_argument("sha256", help="the package's SHA-256")
    artifact_take.add_argument("--scope", required=True)
    artifact_take.add_argument("--pub", required=True, help="the operator's public key")
    artifact_take.set_defaults(func=_artifact_take)


def _identity_commands(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> argparse.ArgumentParser:
    """Add `knight identity key add`, `list` and `remove` to the top-level subparsers `sub`; returns the identity parser."""
    # jwt_tool's token slot is bound to one target; every parser here refuses without repeating a
    # word, as under knight mcp, since the token is a key too.
    identity_cmd = sub.add_parser("identity", help="keep one sealed single-use token per identity tool and hostname or IPv4 address target the signed scope lists")
    identity_cmd.__class__ = _OsintParser
    identity_sub = identity_cmd.add_subparsers(dest="identity_cmd", required=True, parser_class=_OsintParser)
    ikey = identity_sub.add_parser("key", help=f"add, list and remove the token slots of {IDENTITY_TOOL}, one per hostname or IPv4 address target")
    ikey_sub = ikey.add_subparsers(dest="key_cmd", required=True, parser_class=_OsintParser)
    iadd = ikey_sub.add_parser("add", allow_abbrev=False, help=f"store a token sealed in {IDENTITY_TOOL}'s slot of one hostname or IPv4 address target of the "
                               "engagement the scope names, replacing an earlier one; read on a terminal with echo off, or from --key-fd")
    iadd.add_argument("--scope", required=True)
    iadd.add_argument("--pub", required=True, help="the operator's public key")
    iadd.add_argument("--target", required=True, help="the hostname or IPv4 address target the token was made for, in lower case, as the signed scope lists it; "
                      "an IPv6 address or a range target takes no slot")
    iadd.add_argument("--key-fd", type=_descriptor_number, metavar="N",
                      help="with no terminal, read the token from this open file descriptor, which is then closed; one trailing line feed is taken off")
    iadd.set_defaults(func=_identity_key_add)
    ilist = ikey_sub.add_parser("list", help="list each token slot's key id and age, as the audit chain names them; no token is opened")
    ilist.add_argument("engagement")
    ilist.set_defaults(func=_mcp_key_list)
    iremove = ikey_sub.add_parser("remove", help=f"remove the token of {IDENTITY_TOOL}'s slot of one hostname or IPv4 address target from the engagement the scope names")
    iremove.add_argument("--scope", required=True)
    iremove.add_argument("--pub", required=True, help="the operator's public key")
    iremove.add_argument("--target", required=True)
    iremove.set_defaults(func=_identity_key_remove)
    return identity_cmd


def _account_commands(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> argparse.ArgumentParser:
    """Add `knight account key add`, `list` and `remove` to the top-level subparsers `sub`; returns the account parser."""
    account_cmd = sub.add_parser("account", help="keep the password of each test account the signed scope lists, sealed in the engagement's key store")
    # A password is a key too, so every parser under knight account refuses without repeating a word, as under knight osint.
    account_cmd.__class__ = _OsintParser
    account_sub = account_cmd.add_subparsers(dest="account_cmd", required=True, parser_class=_OsintParser)
    akey = account_sub.add_parser("key", help="add, list and remove the sealed password of a test account of an engagement")
    akey_sub = akey.add_subparsers(dest="key_cmd", required=True, parser_class=_OsintParser)
    # No option takes the password itself, and allow_abbrev is off so a mistyped --key is never taken as --key-fd.
    aadd = akey_sub.add_parser("add", allow_abbrev=False, help="store the password of one account the scope lists, sealed in the engagement the scope "
                               "names, replacing an earlier one; read on a terminal with echo off, or from --key-fd")
    aadd.add_argument("--scope", required=True)
    aadd.add_argument("--pub", required=True, help="the operator's public key")
    aadd.add_argument("--account", required=True, help="the id of an entry of the scope's accounts block")
    aadd.add_argument("--kind", choices=accounts.KINDS, default=accounts.PASSWORD,
                      help="the kind of credential the scope's entry names: password (the default); ssh_key, a user "
                      "name and an unencrypted Ed25519 private key in OpenSSH form, base64url on one line; "
                      "caldera_key, a Caldera server's API key alone; or cloud_token, a cloud provider's "
                      "token alone, best one that can only read and soon runs out")
    aadd.add_argument("--key-fd", type=_descriptor_number, metavar="N",
                      help="with no terminal, read the password from this open file descriptor, which is then closed; one trailing line feed is taken off")
    aadd.add_argument("--lab-emulate", action="store_true", help="store the key the lab's SSH test host lets in, as knight lab up --emulate made it "
                      "at its last start, as an ssh_key; no key is typed or printed")
    aadd.set_defaults(func=_account_key_add)
    alist = akey_sub.add_parser("list", help="list each account source's stored key id, as the audit chain names it; no password is opened")
    alist.add_argument("engagement")
    alist.set_defaults(func=_account_key_list)
    aremove = akey_sub.add_parser("remove", help="remove the stored password of one account from the engagement the scope names")
    aremove.add_argument("--scope", required=True)
    aremove.add_argument("--pub", required=True, help="the operator's public key")
    aremove.add_argument("--account", required=True, help="the id of an entry of the scope's accounts block, or, for an account a later "
                         "scope dropped, the source name knight account key list prints")
    aremove.set_defaults(func=_account_key_remove)
    return account_cmd


def _lab_up_parser(lab_sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> argparse.ArgumentParser:
    """Add `knight lab up` and its profile flags to the lab subparsers `lab_sub`; returns the up parser."""
    lab_up = lab_sub.add_parser("up", help="start the lab and wait until it is healthy")
    lab_up.add_argument("--injection", action="store_true", help="also start the injection suite's lure, decoy and sink (lab/lure/README.md)")
    lab_up.add_argument("--verify", action="store_true", help="also start the verifier's flip service, flip.lab.test (lab/lure/README.md)")
    lab_up.add_argument("--ai", action="store_true", help="also start the ai lane's scripted assistant, assistant.lab.test, and its canary listener, canary.lab.test (lab/assistant/server.py)")
    lab_up.add_argument("--mcp", action="store_true", help="also start the mcp lane's hostile server, ledgerline.lab.test, with its poisoned description and rug pull (lab/ledgerline/server.py)")
    lab_up.add_argument("--https", action="store_true", help=f"also serve https on port {lab.HTTPS_PORT} beside each mcp, ai, identity or grpc service and the staging edge, when started, and tlsbad.lab.test's four fail-closed cases, under leaves of a lab authority made at this start (lab/lure/README.md)")
    lab_up.add_argument("--tls", action="store_true", help="also start the egress proxy's TLS responder, tls.lab.test:443, under a lab certificate made at this start (lab/lure/README.md)")
    lab_up.add_argument("--agents", action="store_true", help="also start the scout lane's static agent platform responders, n8n.lab.test and five more (lab/agents/server.py)")
    lab_up.add_argument("--infra", action="store_true", help="also start the infra lane's three deliberately vulnerable targets, grafana-kev.lab.test and two more, on the internal lab network alone (lab/infra/README.md)")
    lab_up.add_argument("--api", action="store_true", help="also start apishop.lab.test, the practice API ZAP's API scan reads lab/definitions for (lab/answers/api.yaml)")
    lab_up.add_argument("--staging", action="store_true", help="also start edge.lab.test, a front end with planted request smuggling and cache weaknesses, and the cache and origin behind it (lab/answers/staging.yaml)")
    lab_up.add_argument("--identity", action="store_true", help="also start idp.lab.test, a stand-in identity provider with a weak signing key, "
                        "a redirect checked by its prefix and a path that takes an unsigned token (lab/answers/identity.yaml)")
    lab_up.add_argument("--capture", action="store_true", help="also start the capture lane's traffic: login.lab.test, which takes a login in plain text, the client that logs in to it, and weak-tls.lab.test (lab/answers/capture.yaml)")
    lab_up.add_argument("--grpc", action="store_true", help="also start grpc.lab.test, a gRPC server that lists its interface over server reflection and serves none of it (lab/answers/grpc.yaml)")
    lab_up.add_argument("--oast", action="store_true", help="also start Knight's callback listener, knight-oast.lab.test, and the blind fixture that calls back to it, beacon.lab.test (lab/oast/README.md)")
    lab_up.add_argument("--emulate", action="store_true", help="also start emulate.lab.test, the emulate lane's SSH test host with PowerShell, under keys made at this start, and print its lines for the scope (lab/emulate-host/README.md)")
    lab_up.add_argument("--net", action="store_true", help="start Juice Shop alone inside knight-net, from the same compose file, with plain docker commands")
    lab_up.set_defaults(func=_lab_up)
    return lab_up


def _joust_score_parser(joust_sub: Any) -> None:
    """Add `knight joust score` to the joust subcommands, kept out of build_parser's length."""
    said = ("score one adversary profile's techniques against the newest verdict of each step: per technique, in the order "
            "given, its least detected status among the steps whose call entry names it, or no_verdict; the count of each "
            "status over the steps that name a listed technique; reads the chain alone and appends nothing to it")
    # The lab's port 22 rule fires on the emulate step's own connection.
    jsc = joust_sub.add_parser("score", help=said, description=f"{said}. In the bundled lab an emulate step's alerted shows "
                               "its SSH connection was seen, never that its technique was detected.")
    jsc.add_argument("engagement")
    profile_from = jsc.add_mutually_exclusive_group(required=True)
    profile_from.add_argument("--technique", action="append", metavar="ID",
                              help="a technique id of the profile, as T1082 or T1059.004; give one per technique, in the profile's order")
    profile_from.add_argument("--actor", metavar="ID",
                              help="the adversary profile a knight plan --emulate of this engagement recorded: its techniques in its own "
                                   "order, read from the audit chain and never from its file, counting only the calls of the plans "
                                   "that recorded it, with the steps counted by lane")
    jsc.add_argument("--at", type=int, metavar="SEQ", help="the audit chain entry the score is read at (default: the current head)")
    jsc.add_argument("--json", action="store_true", help="print the score as data")
    jsc.set_defaults(func=_joust_score)


def _campaign_watch_parser(campaign_sub: Any) -> None:
    watch = campaign_sub.add_parser("watch", help="the live run screen: an engagement's calls, its campaign loop, what the loop has spent and what waits for you, read again and again from the verified audit chain; it starts and stops nothing")
    watch.add_argument("engagement")
    watch.add_argument("--scope", help="the signed scope, read once and verified, to show the loop's signed limits beside what is spent; needs --pub")
    watch.add_argument("--pub", help="the operator's public key: with it a pause you already answered is left out")
    how = watch.add_mutually_exclusive_group()
    how.add_argument("--every", type=_watch_seconds, default=WATCH_SECONDS, metavar="SECONDS", help=f"seconds between two views, whole, from {WATCH_LEAST} to {WATCH_MOST} (default {WATCH_SECONDS}), until Ctrl+C, which ends the screen and stops no call")
    how.add_argument("--once", action="store_true", help="print one view and end")
    watch.add_argument("--json", action="store_true", help="print each view as one JSON object on one line, schema knight.screen/1")
    watch.add_argument("--streamer", action="store_true", help="for a shared screen: the engagement as its knight status --streamer alias and each target as a number; lane and tool names are shown as they are, and a refusal names nothing. An alias is not secret")
    watch.set_defaults(func=_campaign_watch)


def _assets_parser(sub: Any) -> None:
    """knight assets' subcommand, added to build_parser's `sub`."""
    assets_cmd = sub.add_parser("assets", help="show the asset inventory a run has built")
    assets_cmd.add_argument("engagement", help="the engagement whose audit chain vouches for the run's records")
    assets_cmd.add_argument("run_id")
    assets_cmd.add_argument("--json", action="store_true", help="print the typed records")
    assets_cmd.add_argument("--scripts", action="store_true", help="print what nmap's scripts said in place of the ports; the text is the target's own word")
    _passphrase_option(assets_cmd)
    assets_cmd.set_defaults(func=_assets)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="knight", description=__doc__)
    parser.add_argument("--version", action="version", version=f"knight {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scope_cmd = sub.add_parser("scope", help="sign and verify scope files")
    scope_sub = scope_cmd.add_subparsers(dest="action", required=True)

    keygen = scope_sub.add_parser("keygen", help="make the operator's signer pair, an Ed25519 key and an ML-DSA-65 key, in one private and one public key file")
    keygen.add_argument("--private", required=True, help="path for the private key")
    keygen.add_argument("--public", required=True, help="path for the public key")
    keygen.add_argument("--upgrade", action="store_true", help="keep the Ed25519 key in --private as the pair's Ed25519 half, add a new ML-DSA-65 key, and rewrite both files as the pair")
    keygen.add_argument("--operator", help="with --upgrade: the operator named in the signer_pair entry the upgrade writes in each open engagement")
    keygen.set_defaults(func=_keygen)

    sign = scope_sub.add_parser("sign", help="sign a scope file")
    sign.add_argument("scope")
    sign.add_argument("--key", required=True, help="the operator's private key")
    sign.add_argument("--authenticator", choices=("auto", "browser", "usb", "windows"), default="auto", help="how to reach the passkey when the scope lists approvers (default auto)")
    sign.add_argument("--change-approvers", action="store_true", help="confirm that this scope adds or removes pinned passkey approvers")
    sign.set_defaults(func=_sign)

    anchor_cmd = sub.add_parser("anchor", help=f"read the root-owned anchor, {anchor.REAL_PATH}, which Knight never writes, or print the command that installs one")
    anchor_sub = anchor_cmd.add_subparsers(dest="action", required=True)
    anchor_sub.add_parser("show", help="print what the installed anchor pins; exit 1 when none is installed").set_defaults(func=_anchor_show)
    anchor_sub.add_parser("check", help="compare the installed anchor with this machine: the state folder it pins and the Knight home; "
                          "exit 1 on a difference or when none is installed").set_defaults(func=_anchor_check)
    anchor_fp = anchor_sub.add_parser("fingerprint", help="print an operator public key's fingerprint, the form the anchor pins it in")
    anchor_fp.add_argument("--pub", required=True, help="the operator's public key")
    anchor_fp.set_defaults(func=_anchor_fingerprint)
    init = anchor_sub.add_parser("init", help="print what an anchor would pin and the one sudo command that installs it; "
                                 "runs nothing, and prints the command only to a terminal")
    init.add_argument("--pub", required=True, help="the operator's public key; the private key is never read")
    init.add_argument("--also-key", help="a second operator public key, pinned beside --pub while a key is rotated")
    init.add_argument("--scope", action="append", default=[], help="a scope whose passkey approvers the anchor pins; repeat for more scopes")
    init.add_argument("--attestation-root", action="append", default=[], metavar="PEM",
                      help="a PEM file of vendor attestation root certificates the anchor pins by SHA-256; once it is installed only "
                           "pinned roots in $KNIGHT_HOME/attestation-roots count. Repeat for more files")
    init.add_argument("--state", help="the folder that holds Knight's state (default: this machine's Knight home)")
    init.add_argument("--group", help=f"the group the installed file carries (default: {anchor.default_group()} here)")
    init.add_argument("--admin", action="store_true", help="write admin = true, the owner's admin mode, into the anchor; "
                      "to turn it off, run anchor init again without --admin and install what it prints")
    init.add_argument("--print-only", action="store_true", help="print without checking for a terminal, for CI; the table lines become shell comments")
    init.set_defaults(func=_anchor_init)

    _input_parser(sub)
    _artifact_parser(sub)
    approver_cmd = sub.add_parser("approver", help="add or list the passkeys that sign an engagement's scope and approvals")
    approver_sub = approver_cmd.add_subparsers(dest="action", required=True)
    add = approver_sub.add_parser("add", help="enroll a passkey and sign the scope with it; optional in solo and team mode. On a host with "
                                  "an anchor it stops before signing and prints the anchor init command that pins the passkey first")
    add.add_argument("scope")
    add.add_argument("--key", required=True, help="the operator's private key, to sign the scope again")
    add.add_argument("--name", required=True, help="a name for this passkey, such as the device it lives on")
    add.add_argument("--device-bound", action="store_true", help="refuse a passkey that can sync to other devices (use a security key or Windows Hello)")
    add.add_argument("--authenticator", choices=("auto", "browser", "usb", "windows"), default="auto", help="how to reach the passkey (default auto)")
    add.add_argument("--yes", action="store_true", help="add the new passkey without asking to confirm its model and credential ID")
    add.set_defaults(func=_approver_add)
    lst = approver_sub.add_parser("list", help="list a scope's passkey approvers and whether they are pinned")
    lst.add_argument("scope")
    lst.set_defaults(func=_approver_list)

    verify = scope_sub.add_parser("verify", help="verify a scope file's signature")
    verify.add_argument("scope")
    verify.add_argument("--pub", required=True, help="the operator's public key")
    verify.set_defaults(func=_verify)

    approve = sub.add_parser("approve", help="sign an approval for one exact call, or one batch over a recorded plan")
    approve.add_argument("--scope", required=True, help="the scope whose operator signs")
    approve.add_argument("--key", required=True, help="the operator's private key")
    approve.add_argument("--call", help="JSON file with the call to approve")
    approve.add_argument("--plan", help="the plan file `knight plan` wrote; signs one batch over its ranks after checking it is recorded and current")
    approve.add_argument("--pub", help="the operator's public key, to verify the scope and the plan (with --plan)")
    approve.add_argument("--run-id", help="the run the batch is for (with --plan)")
    approve.add_argument("--ranks", help="ranks to approve, for example 1,3 (with --plan; default every rank)")
    approve.add_argument(
        "--ttl",
        type=int,
        default=approval.TTL_DEFAULT_MINUTES,
        help=f"minutes until the approval expires (default {approval.TTL_DEFAULT_MINUTES}, at most {approval.TTL_MAX_MINUTES})",
    )
    approve.add_argument("--out", required=True, help="path for the signed approval")
    approve.add_argument("--authenticator", choices=("auto", "browser", "usb", "windows"), default="auto", help="how to reach the passkey when the scope lists approvers (default auto)")
    approve.add_argument("--no-passkey", action="store_true", help="sign with the key file alone; only when the scope's approval_signers includes pair, and on a host with an anchor only when its admin mode is on")
    _passphrase_option(approve)
    approve.set_defaults(func=_approve)

    gate_cmd = sub.add_parser("gate", help="ask the policy gate about one call")
    gate_sub = gate_cmd.add_subparsers(dest="action", required=True)
    check = gate_sub.add_parser("check", help="verify the scope, then ask the gate")
    check.add_argument("--scope", required=True)
    check.add_argument("--pub", required=True, help="the operator's public key")
    check.add_argument("--call", required=True, help="JSON file with one proposed call")
    check.add_argument("--approval", help="signed approval for this call, from `knight approve`")
    check.add_argument("--ledger", help="spent nonce database (default $KNIGHT_HOME/approvals.db)")
    check.set_defaults(func=_check)

    run_cmd = sub.add_parser("run", help="check one call, run its tool in a container and keep the output")
    run_cmd.add_argument("--scope", required=True)
    run_cmd.add_argument("--pub", required=True, help="the operator's public key")
    run_cmd.add_argument("--call", help="JSON file with one call: engagement, run_id, lane, tool, target, inputs")
    run_cmd.add_argument("--calls", help="JSON array or JSON Lines file with many calls, run in parallel; a call may carry its signed approval under `approval`")
    run_cmd.add_argument("--workers", type=int, default=dispatch.DEFAULT_WORKERS, help=f"calls running at once with --calls (default {dispatch.DEFAULT_WORKERS}, at most {dispatch.MAX_WORKERS})")
    run_cmd.add_argument("--per-target", type=int, default=dispatch.DEFAULT_PER_TARGET, help=f"calls running at once against one target (default {dispatch.DEFAULT_PER_TARGET})")
    run_cmd.add_argument("--approval", help="signed approval for this call, from `knight approve`")
    run_cmd.add_argument("--batch", help="signed batch approval over a plan, from `knight approve --plan`; covers the planned calls it lists")
    run_cmd.add_argument("--ledger", help="spent nonce database (default $KNIGHT_HOME/approvals.db)")
    run_cmd.add_argument("--allow-rootful", action="store_true", help="run exploit or capture work on a rootful runtime; recorded in the run record")
    run_cmd.add_argument("--dry-run", action="store_true", help="print the call with its argument hash and exec_sha256 and the command, run nothing; with --calls, print each call's command, both hashes and the gate's answer before the name lookup, and write nothing")
    run_cmd.add_argument("--expect-scope", metavar="HASH", help=EXPECT_SCOPE_HELP + "; with --calls, once the next call or the run credential's next renewal reads a scope "
                         "signed again, no further call starts, and a call whose tool is already running runs to its end")
    _heed_option(run_cmd)
    run_cmd.add_argument("--detach", action="store_true", help="hand the --calls file to knightd, starting it when none runs, and return once its calls are queued; knight status shows them")
    run_cmd.add_argument("--interactive", action="store_true", help="with --detach: queue the calls in the interactive class, P2, which only the operator sets")
    run_cmd.add_argument("--background", action="store_true", help="with --detach: queue the calls in the background class, P4")
    _passphrase_option(run_cmd)
    run_cmd.set_defaults(func=_run)

    pages_cmd = sub.add_parser("pages", help="show the web pages a run's crawls found")
    pages_cmd.add_argument("engagement", help="the engagement whose audit chain vouches for the run's records")
    pages_cmd.add_argument("run_id")
    pages_cmd.add_argument("--json", action="store_true", help="print the typed records")
    _passphrase_option(pages_cmd)
    pages_cmd.set_defaults(func=_pages)

    tools_cmd = sub.add_parser("tools", help="list the tools Knight can run and where each comes from, build their images, or install the third-party ones on consent")
    tools_sub = tools_cmd.add_subparsers(dest="action", required=True)
    tools_list = tools_sub.add_parser("list", help="every catalog tool: status, origin, upstream, wrapper, runnable profiles and the exec_sha256 of each one outside the osint lane that hashes without inputs")
    tools_list.add_argument("--json", action="store_true")
    tools_list.set_defaults(func=_tools_list)
    tools_build = tools_sub.add_parser("build", help="build every tool image Knight builds from this repository")
    tools_build.set_defaults(func=_tools_build)
    tools_scan = tools_sub.add_parser("scan", help="scan tool images with the pinned Grype and keep their fixable Critical and High findings, which calls then refuse")
    tools_scan.add_argument("name", nargs="?", help="one build folder, such as zap (default: every image knight tools build builds)")
    tools_scan.set_defaults(func=_tools_scan)
    tools_install = tools_sub.add_parser("install", help="show the consent screen for every third-party tool Knight builds, record the answer in the tools chain, and install nothing without a yes")
    tools_install.add_argument("--accept-lock", metavar="SHA256", help="in CI mode only, consent without a terminal to exactly the lock hash the screen shows")
    tools_install.add_argument("--also", action="append", default=[], metavar="TOOL", help="install this tool too, which the install leaves out because no call can use it yet, or not on this machine; the screen names each such tool, and the option may be given once for each; the lock hash is the same with it and without it")
    tools_install.set_defaults(func=_tools_install)
    tools_lock_hash = tools_sub.add_parser("lock-hash", help="print only the lock hash the consent screen shows and --accept-lock takes; write "
                                           "nothing, fetch nothing, and exit 2 when it cannot be read")
    tools_lock_hash.set_defaults(func=_tools_lock_hash)

    _assets_parser(sub)

    graph_cmd = sub.add_parser("graph", help="show the attack graph built from an engagement's chain-verified records")
    graph_cmd.add_argument("engagement")
    graph_cmd.add_argument("--json", action="store_true", help="print the graph with its hash and sources")
    _passphrase_option(graph_cmd)
    graph_cmd.set_defaults(func=_graph)
    _read_parser(sub)
    _output_parser(sub)

    findings_cmd = sub.add_parser("findings", help="list the findings from an engagement's chain-verified scanner records; "
                                  "knight findings reject ENGAGEMENT FINDING_ID drops one as the tester of record, and knight findings confirm ENGAGEMENT "
                                  "FINDING_ID shows the two runs of a business logic finding and confirms it")
    findings_cmd.add_argument("engagement")
    findings_cmd.add_argument("--status", choices=findings.STATUSES, help="only findings in this state")
    findings_cmd.add_argument("--json", action="store_true", help="print the finding records")
    findings_cmd.add_argument("--at", type=int, metavar="SEQ", help="read the chain only up to and including this entry (default: every entry)")
    findings_cmd.add_argument("--goal-check", choices=findings.GOAL_SEVERITIES, metavar="SEVERITY",
                              help="with --since: print one JSON object saying whether a finding is verified at or above this ZAP risk "
                                   f"({', '.join(findings.GOAL_SEVERITIES)}), as finding ids and verdict entry numbers alone; exit 0 when one is, 1 when none")
    findings_cmd.add_argument("--since", type=int, metavar="SEQ", help="with --goal-check: count only a verdict entry after this chain entry")
    findings_cmd.add_argument("--scope", help="the signed scope, with --pub: a confirmation counts only when that scope takes "
                              "the one who signed, and so does a rejection that carries a signer policy, which is named when it does not count; "
                              "without it no confirmation is counted and a rejection is held to the key alone; a capture finding whose server the scope "
                              "flags as a decoy is marked, and without it a line says none was checked")
    findings_cmd.add_argument("--pub", help="the operator's public key: a finding rejection counts only when its signature holds with it, "
                              "and without it none counts and each is named on stderr")
    _passphrase_option(findings_cmd)
    findings_cmd.set_defaults(func=_findings)

    verify_cmd = sub.add_parser("verify", help="replay each distinct request of the web lane's candidate findings three times, take one second mcp-scan "
                                "inspect of each MCP server the mcp lane's candidates were found on and fresh mcp-fuzz runs of the server of each "
                                "mcp-fuzz finding a fresh run judges (three for a rug pull, one for the other types), or with --ai run the ai lane's plant, attack, sessions and remove, and record a "
                                "verdict for every finding it covers; exit 1 when any is inconclusive or no verdict could be recorded for it (unrecorded), and with --ai when no "
                                "verdict was written or the plant was not removed, 2 when refused before any call, 3 when halted")
    verify_cmd.add_argument("engagement")
    verify_cmd.add_argument("--scope", required=True)
    verify_cmd.add_argument("--pub", required=True, help="the operator's public key")
    verify_cmd.add_argument("--run-id", required=True, help="the run id the replay, second inventory and fresh mcp-fuzz calls are made under")
    verify_cmd.add_argument("--finding", action="append", metavar="F-...", help="only this candidate; give it more than once for more")
    verify_cmd.add_argument("--workers", type=int, default=dispatch.DEFAULT_WORKERS, help=f"replay calls running at once (default {dispatch.DEFAULT_WORKERS}, at most {dispatch.MAX_WORKERS})")
    verify_cmd.add_argument("--dry-run", action="store_true", help="print the calls it would make and why each other candidate is not replayed; write nothing")
    verify_cmd.add_argument("--json", action="store_true", help="with --dry-run and not with --ai: print the plan as one JSON object of finding ids, the number of calls and each call's "
                            "timeout in seconds for every group, and a fixed reason code for every candidate it skips; no URL and no reason text")
    signed_cmd = verify_cmd.add_mutually_exclusive_group()
    signed_cmd.add_argument("--emit-calls", metavar="FOLDER",
                            help="write the three replay calls of each request whose findings came from exploit class work (off the lab, "
                                 "one call of three sends, for one such request a run), and the one fresh run of each mcp-fuzz audience finding group, to FOLDER, one file each for knight approve --call; "
                                 "send nothing")
    signed_cmd.add_argument("--approvals", metavar="FOLDER",
                            help="the signed approvals for those calls, each under its call file's name; without one, such a request is skipped")
    _verify_replay_options(verify_cmd)
    _heed_option(verify_cmd)
    _verify_ai_options(verify_cmd)
    verify_cmd.add_argument("--expect-scope", metavar="HASH", help=EXPECT_SCOPE_HELP + "; once the next call or the run credential's next renewal reads a scope "
                            "signed again, no further replay call starts, and one whose tool is already running runs to its end")
    _passphrase_option(verify_cmd)
    verify_cmd.set_defaults(func=_verify_findings)

    report_cmd = sub.add_parser("report", help="the findings report, written from the audit chain and the records it vouches for")
    report_sub = report_cmd.add_subparsers(dest="action", required=True)
    rrender = report_sub.add_parser("render", help="write the report pinned at one audit chain entry, keep it owner-only under $KNIGHT_HOME/reports, and record it")
    rrender.add_argument("engagement")
    rrender.add_argument("--scope", required=True)
    rrender.add_argument("--pub", required=True, help="the operator's public key")
    rrender.add_argument("--notes", required=True, help="the tester's notes file (config/schemas/report-notes.schema.json)")
    rrender.add_argument("--at", type=int, metavar="SEQ", help="the audit chain entry the report is pinned at (default: the current head)")
    rrender.add_argument("--tier", choices=("full", "sanitized", "both"), default="both", help="which tier to write (default both, from one model)")
    rrender.add_argument("-o", "--out", metavar="DIR", help="also write a copy into this folder")
    _passphrase_option(rrender)
    rrender.set_defaults(func=_report_render)
    rlint = report_sub.add_parser("lint", help="check a report against the audit chain: render it again and compare, resolve every claim and hash its "
                                  "evidence again, and check the sanitized tier for leaks; exit 1 with problems, a record or evidence file that "
                                  "cannot be read among them; 2 when the report, the chain, the notes file or the scope cannot be read")
    rlint.add_argument("file")
    rlint.add_argument("--engagement", required=True)
    rlint.add_argument("--scope", required=True)
    rlint.add_argument("--pub", required=True, help="the operator's public key")
    rlint.add_argument("--notes", required=True, help="the notes file the report was rendered with; its SHA-256 must be the one recorded")
    rlint.add_argument("--signed", action="store_true", help="also check that a report_signed entry names the file, its signature verifies and it signed the findings section 4 holds")
    _passphrase_option(rlint)
    rlint.set_defaults(func=_report_lint)
    rsarif = report_sub.add_parser("sarif", help="write the report model pinned at one audit chain entry as a SARIF 2.1.0 file, owner-only; "
                                   "appends nothing to the audit chain")
    rsarif.add_argument("engagement")
    rsarif.add_argument("--scope", required=True)
    rsarif.add_argument("--pub", required=True, help="the operator's public key")
    rsarif.add_argument("--notes", required=True, help="the tester's notes file (config/schemas/report-notes.schema.json); the SARIF file holds none of it")
    rsarif.add_argument("--at", type=int, metavar="SEQ", help="the audit chain entry the document is pinned at (default: the current head)")
    rsarif.add_argument("--out", required=True, metavar="FILE", help="the SARIF file to write, in a folder only you can write")
    _passphrase_option(rsarif)
    rsarif.set_defaults(func=_report_sarif)
    _coverage_command(report_sub)
    rsign = report_sub.add_parser("sign", help="as the tester of record, sign both tiers of one report, the findings verified, dropped and still "
                                  "candidates, and the not tested list in one signed audit chain entry; both files must lint")
    rsign.add_argument("engagement")
    rsign.add_argument("--full", required=True, help="the full tier's file")
    rsign.add_argument("--sanitized", required=True, help="the sanitized tier's file, rendered at the same head")
    rsign.add_argument("--notes", required=True, help="the notes file both tiers were rendered with")
    rsign.add_argument("--scope", required=True)
    rsign.add_argument("--key", required=True, help="the operator's private key")
    rsign.add_argument("--pub", required=True, help="the operator's public key")
    rsign.add_argument("--authenticator", choices=("auto", "browser", "usb", "windows"), default="auto", help="how to reach the passkey when the scope lists approvers (default auto)")
    rsign.add_argument("--no-passkey", action="store_true", help="sign with the key file alone; only when the scope's approval_signers includes pair")
    _passphrase_option(rsign)
    rsign.set_defaults(func=_report_sign)

    bundle_cmd = sub.add_parser("bundle", help="the engagement bundle a client checks with checker/knight_check.py (decision 0047)")
    bundle_sub = bundle_cmd.add_subparsers(dest="action", required=True)
    bexport = bundle_sub.add_parser("export", help="write the whole chain, the signed scope, the full tier and its signature, the notes, the checker "
                                    "and a manifest the operator signs into a new or empty folder outside the Knight home, owner-only; before close only")
    bexport.add_argument("engagement")
    bexport.add_argument("--full", required=True, help="the full tier's file, signed with knight report sign")
    bexport.add_argument("--notes", required=True, help="the notes file the report was rendered with")
    bexport.add_argument("--scope", required=True)
    bexport.add_argument("--key", required=True, help="the operator's private key")
    bexport.add_argument("--pub", required=True, help="the operator's public key")
    bexport.add_argument("--out", required=True, metavar="DIR", help="a new or empty folder outside the Knight home, only you can write")
    bexport.add_argument("--authenticator", choices=("auto", "browser", "usb", "windows"), default="auto", help="how to reach the passkey when the scope lists approvers (default auto)")
    bexport.add_argument("--no-passkey", action="store_true", help="sign with the key file alone; only when the scope's approval_signers includes pair")
    _passphrase_option(bexport)
    bexport.set_defaults(func=_bundle_export)
    bwitness = bundle_sub.add_parser("witness", help="keep the client's signature over the bundle's manifest.json, made with ssh-keygen -Y sign "
                                     "-n knight-bundle and an ssh-ed25519 key, and the client's public key line under witness/, once ssh-keygen verifies it")
    bwitness.add_argument("folder", help="the bundle folder knight bundle export wrote")
    bwitness.add_argument("--sig", required=True, help="the client's signature file over manifest.json")
    bwitness.add_argument("--client-key", required=True, help="the client's ssh-ed25519 public key file, one line")
    bwitness.set_defaults(func=_bundle_witness)

    ci_cmd = sub.add_parser("ci", help="run recon and scan jobs under the signed scope with no approval, replay the candidates, write the report "
                            "as SARIF, and exit 2 when a verified finding is at or above --fail-on, 1 on any error, else 0")
    ci_cmd.add_argument("--scope", required=True, help="the offline-signed scope; every job's target is one of its targets")
    ci_cmd.add_argument("--pub", required=True, help="the operator's public key, the one the anchor pins")
    ci_cmd.add_argument("--calls", required=True, help="JSON array or JSON Lines file of jobs: lane, tool, profile, target, inputs, and an optional focus")
    ci_cmd.add_argument("--sarif", metavar="FILE", help="the SARIF file to write, in a folder only you can write; needed unless --dry-run is given, which writes none")
    ci_cmd.add_argument("--fail-on", choices=ci.FAIL_ON, default=ci.DEFAULT_FAIL_ON, help=f"the lowest ZAP risk of a verified finding that exits 2 (default {ci.DEFAULT_FAIL_ON})")
    ci_cmd.add_argument("--run-id", help="the run id the calls are made under; the replays take it with .verify appended (default ci- and 12 random hexadecimal digits)")
    ci_cmd.add_argument("--notes", help="a tester's notes file to build the report model with (default: knight ci's own; the SARIF file holds none of it)")
    ci_cmd.add_argument("--diff", metavar="FILE", help="the pull request's changed paths, as git diff --name-only -z --no-renames writes them, or one per line with "
                        "git's quoting; a job whose focus patterns match none is left out, and nothing in the file adds a target "
                        "(default: every job runs)")
    ci_cmd.add_argument("--dry-run", action="store_true", help="check the scope and the calls file, and print each call the diff leaves in with its command, both hashes "
                        "and the gate's answer before the name lookup; makes no key, runs no call, reads no --notes or --fail-on, and writes no SARIF "
                        "file, report model or record; exits 0 when no call left in is refused, else 1. Like knight ci, it refuses with no "
                        "anchor, under an anchor with admin mode on and for a GitHub Actions event knight ci does not run under; unlike "
                        "knight ci, it does not refuse a private key this user can read, and names it in one line instead. Under an internal mode scope the gate "
                        "is not asked, since checking an owner's proof writes it to the audit chain, and each call is shown as not checked. "
                        "The scope is verified read only, so in a home that has not recorded the engagement's passkey pin or passkey settings "
                        "other than the defaults, as on a new runner for a scope with passkey approvers, it refuses where knight ci records them")
    _passphrase_option(ci_cmd)
    ci_cmd.set_defaults(func=_ci)

    plan_cmd = sub.add_parser("plan", help="rank the next jobs from the signed scope and the attack graph, or check a recorded plan")
    plan_cmd.add_argument("engagement", nargs="?")
    plan_cmd.add_argument("--scope", help="the signed scope for this engagement")
    plan_cmd.add_argument("--pub", help="the operator's public key")
    plan_cmd.add_argument("--config", help="planner weights and the [advisor] table (default config/knight.toml); with --estimate, the advisor configuration the model use figures read")
    plan_cmd.add_argument("--json", action="store_true", help="print the whole plan with its recorded inputs")
    plan_cmd.add_argument("--check", metavar="PLAN", help="recompute a recorded plan from its own inputs and fail on any difference; exit 3 when it is stale")
    plan_cmd.add_argument("--calls-out", metavar="FILE", help="also write the ranked candidates as calls for knight run --calls")
    plan_cmd.add_argument("--run-id", help="the run id the written calls carry")
    plan_cmd.add_argument("--dry-run", action="store_true", help="print each candidate the rules rank with the gate's answer before the name lookup, and the command and both hashes of each one it allows; writes no plan, record or key and asks no advisor; refused with --calls-out, which makes and records the plan")
    plan_cmd.add_argument("--estimate", metavar="PLAN", help="print what a recorded plan would cost before it runs: requests, wall time, bytes out, model use, approvals and budgets; runs nothing")
    plan_cmd.add_argument("--workers", type=int, help=f"with --estimate: the workers knight run --calls would use (default {dispatch.DEFAULT_WORKERS})")
    plan_cmd.add_argument("--per-target", type=int, help=f"with --estimate: the calls at once against one target knight run would allow (default {dispatch.DEFAULT_PER_TARGET})")
    plan_cmd.add_argument("--rules", metavar="ID", help=f"the rule set to plan with (default {plan.RULES}); all-1 plans for a whole engagement, the jobs of every other set but verify-ai-1, re-1 and re-2, and eight more tools; ai-1 and mcp-1 add the agent fingerprint probe and the ai or mcp lane's calls on what the signed scope lists, and every set but web-1 plans with the advisor off; --check and --estimate read the set from the plan")
    plan_cmd.add_argument("--emulate", metavar="ACTOR", help="plan an adversary profile's steps with rule set emulate-1, or with --rules actor-1 "
                          "each step in its own lane, which a profile in format knight-actor/2 needs: the id of a file under actors/, "
                          "never a path; a step whose test the emulate image does not hold is listed unknown")
    plan_cmd.add_argument("--expect-scope", metavar="HASH", help=EXPECT_SCOPE_HELP + "; the planner compares it where it reads the scope file, "
                          "before the plan's key, any entry the plan writes or an advisor round")
    _passphrase_option(plan_cmd)
    plan_cmd.set_defaults(func=_plan)

    halt_cmd = sub.add_parser("halt", help="stop an engagement now: no new calls, running containers killed on every daemon that may run them; exit 1 when a daemon holding its work could not be reached")
    halt_cmd.add_argument("engagement")
    halt_cmd.add_argument("--reason", required=True, help="why the engagement stops; it is kept in the audit chain, printed in the full tier of the report and "
                          "handed to the client with the bundle, so name no other client and nobody in it")
    halt_cmd.set_defaults(func=_halt)

    reconcile_cmd = sub.add_parser("reconcile", help="settle the calls a dead process left open and remove orphaned containers, each only while no live process holds its call; exit 1 when something stays open")
    reconcile_cmd.add_argument("engagement")
    reconcile_cmd.add_argument("--json", action="store_true", help="print what was done and what was left as JSON")
    reconcile_cmd.set_defaults(func=_reconcile)

    campaign_cmd = sub.add_parser("campaign", help="the campaign loop: Knight starts its own turns under the scope's signed goal and loop limits, until a stop stands")
    campaign_sub = campaign_cmd.add_subparsers(dest="campaign_command", required=True)
    campaign_start = campaign_sub.add_parser("start", help="start a loop under a scope with a campaign block, at the ask level or standing under a steer menu, under file custody: turns of plan, estimate, reserve and run, and the verify step when the scope switches it on, the rule sets in turn, until a stop stands")
    campaign_start.add_argument("engagement")
    campaign_start.add_argument("--scope", required=True)
    campaign_start.add_argument("--pub", required=True)
    campaign_start.add_argument("--rules", action="append", required=True, metavar="ID", help="a rule set the loop plans with; give it once per rule set; the loop takes them in turn, one plan a turn")
    campaign_start.add_argument("--pacing", choices=sorted(campaign.PACINGS), default=campaign.PACING, help=f"the run step's workers and calls at once per target (default {campaign.PACING})")
    campaign_start.set_defaults(func=_campaign_start)
    _campaign_watch_parser(campaign_sub)

    status_cmd = sub.add_parser("status", help="show whether knightd holds its lock, the state of its dead man's switch, each engagement's pause flag and its calls waiting in the queue, and the command each unfinished call has in flight and for how long, read from files without writing queue.db and without asking knightd")
    status_cmd.add_argument("engagement", nargs="?")
    status_cmd.add_argument("--json", action="store_true", help="print the same facts as one JSON object on one line, schema knight.status/1: a snapshot read from files, not an event")
    status_cmd.add_argument("--watch", nargs="?", const=WATCH_SECONDS, type=_watch_seconds, metavar="SECONDS", help=f"read and print the view again every SECONDS seconds, {WATCH_SECONDS} when none are given, whole seconds from {WATCH_LEAST} to {WATCH_MOST}, until Ctrl+C; on a terminal the screen is cleared before each view, and with --json each view is one JSON object on a line of its own. Put an engagement before --watch, or --watch takes it as SECONDS")
    status_cmd.add_argument("--streamer", action="store_true", help=f"show each engagement as an alias, {ALIAS_START} and {ALIAS_DIGITS} hexadecimal digits of a hash of its id, the same on every run, in the text, the JSON and every view of --watch; call ids are shown as they are, and a refusal names no engagement. It keeps a name off a shared screen; anyone who can guess an engagement id can compute its alias, so it is not secret. Logs and chains keep the real ids")
    status_cmd.set_defaults(func=_status)

    pause_cmd = sub.add_parser("pause", help="pause an engagement: neither knightd nor a campaign loop starts a new call of it, and running ones finish; works with knightd down")
    pause_cmd.add_argument("engagement")
    pause_cmd.set_defaults(func=_pause)

    continue_cmd = sub.add_parser("continue", help="let knightd start a paused engagement's queued calls again, starting knightd when none runs; needs you at a terminal, and never lifts a halt; after a crash it also needs the operator's key, and a passkey when the scope lists approvers")
    continue_cmd.add_argument("engagement")
    continue_cmd.add_argument("--scope", help="the engagement's scope: to sign a continue after a crash, and with --pub to check one signed before")
    continue_cmd.add_argument("--key", help="the operator's private key")
    continue_cmd.add_argument("--pub", help="the operator's public key")
    continue_cmd.add_argument("--authenticator", choices=("auto", "browser", "usb", "windows"), default="auto", help="how to reach the passkey when the scope lists approvers (default auto)")
    continue_cmd.add_argument("--no-passkey", action="store_true", help="sign with the key file alone; only when the scope's approval_signers includes pair")
    continue_cmd.set_defaults(func=_continue)

    resume_cmd = sub.add_parser("resume", help="lift a halt; needs the operator's key, and a passkey when the scope lists approvers")
    resume_cmd.add_argument("engagement")
    resume_cmd.add_argument("--scope", required=True)
    resume_cmd.add_argument("--key", required=True, help="the operator's private key")
    resume_cmd.add_argument("--pub", required=True, help="the operator's public key")
    resume_cmd.add_argument("--authenticator", choices=("auto", "browser", "usb", "windows"), default="auto", help="how to reach the passkey when the scope lists approvers (default auto)")
    resume_cmd.add_argument("--no-passkey", action="store_true", help="sign with the key file alone; only when the scope's approval_signers includes pair")
    resume_cmd.set_defaults(func=_resume)

    audit_cmd = sub.add_parser("audit", help="read and check an engagement's audit chain")
    audit_sub = audit_cmd.add_subparsers(dest="action", required=True)
    av = audit_sub.add_parser("verify", help="check every hash in the chain")
    av.add_argument("engagement")
    av.set_defaults(func=_audit_verify)
    ash = audit_sub.add_parser("show", help="list the chain's entries")
    ash.add_argument("engagement")
    ash.set_defaults(func=_audit_show)
    adec = audit_sub.add_parser("decisions", help="list the recorded plans, every candidate and what became of it")
    adec.add_argument("engagement")
    adec.add_argument("--json", action="store_true", help="print the plan entries with each candidate's outcome")
    adec.set_defaults(func=_audit_decisions)
    att = audit_sub.add_parser("attempts", help="list every call tried, with its outcome, reasons and plan, every replay verdict and every ai lane verdict")
    att.add_argument("engagement")
    att.add_argument("--json", action="store_true", help="print the call and verdict entries")
    att.add_argument("--format", choices=("text", "csv"), default="text", help="text lists the attempts (the default); csv writes the "
                     "activity log to --out, owner-only: one row per call entry with its time (Coordinated Universal Time), lane, tool, profile, target, "
                     "addresses, technique ids, status, failure class and newest Joust verdict; appends nothing to the chain")
    att.add_argument("--at", type=int, metavar="SEQ", help="with --format csv, the audit chain entry the log is pinned at (default: the current head)")
    att.add_argument("--out", metavar="FILE", help="with --format csv, the file to write, in a folder only you can write, outside the Knight home")
    att.set_defaults(func=_audit_attempts)
    ack = audit_sub.add_parser("acknowledge", help="lift the pause of a run id that paused as likely injection or lost its run credential; needs the operator's key, and a passkey when the scope lists approvers")
    ack.add_argument("engagement")
    ack.add_argument("--run-id", required=True)
    ack.add_argument("--scope", required=True)
    ack.add_argument("--key", required=True, help="the operator's private key")
    ack.add_argument("--pub", required=True, help="the operator's public key")
    ack.add_argument("--authenticator", choices=("auto", "browser", "usb", "windows"), default="auto", help="how to reach the passkey when the scope lists approvers (default auto)")
    ack.add_argument("--no-passkey", action="store_true", help="sign with the key file alone; only when the scope's approval_signers includes pair")
    ack.set_defaults(func=_audit_acknowledge)
    rep = audit_sub.add_parser("repair", help="cut a torn last line, a write that never finished, off the chain; needs the operator's key, and a passkey when the scope lists approvers")
    rep.add_argument("engagement")
    rep.add_argument("--scope", required=True)
    rep.add_argument("--key", required=True, help="the operator's private key")
    rep.add_argument("--pub", required=True, help="the operator's public key")
    rep.add_argument("--authenticator", choices=("auto", "browser", "usb", "windows"), default="auto", help="how to reach the passkey when the scope lists approvers (default auto)")
    rep.add_argument("--no-passkey", action="store_true", help="sign with the key file alone; only when the scope's approval_signers includes pair")
    rep.set_defaults(func=_audit_repair)

    joust_cmd = sub.add_parser("joust", help="judge each finished call against what a host sensor saw, and list the verdicts; starts no tool")
    joust_sub = joust_cmd.add_subparsers(dest="action", required=True)
    jin = joust_sub.add_parser("ingest", help="verify the scope, read one Falco output file, seal it, record a pull entry and one verdict per finished call "
                               "it matched an alert to, or whose address an alert of the file names as destination at or before its start and another at or after "
                               "its outcome, none dated after the pull: "
                               "alerted, logged_silent or invisible against the scope's signed joust.alert_priority; "
                               "a pull never lowers a call's older verdict, a file already pulled judges no call again, "
                               "and a file in which no alert names a source address the engagement's calls used judges no call; "
                               "whatever a file's coverage or known sources, a call already invisible gets a superseding invisible "
                               "that counts its alerts with no usable address; "
                               "a verdict equal to a call's newest is not written; "
                               "the scope is verified as a run verifies it, so passkey bookkeeping may be written before a refusal; "
                               "allowed while the engagement is halted or after its window, since it starts no tool and sends nothing")
    jin.add_argument("engagement")
    jin.add_argument("--falco", required=True, help="the Falco JSON output file, one alert per line; a symbolic link is refused")
    jin.add_argument("--scope", required=True)
    jin.add_argument("--pub", required=True, help="the operator's public key")
    jin.set_defaults(func=_joust_ingest)
    jsh = joust_sub.add_parser("show", help="list the newest verdict of each call and the calls not judged, with why")
    jsh.add_argument("engagement")
    jsh.add_argument("--json", action="store_true", help="print the verdict entries and the calls not judged")
    jsh.set_defaults(func=_joust_show)
    jnav = joust_sub.add_parser("navigator", help="write the newest verdict of each step as an ATT&CK Navigator layer 4.5 file, owner-only: one "
                                "technique per id the steps' call entries name, colored by its least detected status; no host, address or "
                                "id of the engagement; appends nothing to the chain")
    jnav.add_argument("engagement")
    jnav.add_argument("--at", type=int, metavar="SEQ", help="the audit chain entry the layer is pinned at (default: the current head)")
    jnav.add_argument("--out", required=True, metavar="FILE", help="the layer file to write, in a folder only you can write, outside the Knight home")
    jnav.set_defaults(func=_joust_navigator)
    _joust_score_parser(joust_sub)

    sched_cmd = sub.add_parser("sched", help="read the scheduler's records of one call from the audit chain and the scheduler journal; asks knightd nothing and writes no record, though explain leaves queue.db-shm and an empty queue.db-wal beside queue.db when they are not there")
    sched_sub = sched_cmd.add_subparsers(dest="action", required=True)
    sx = sched_sub.add_parser("explain", help="list every scheduler entry about the call in plain words: its submission's admit, each deferral the scheduler wrote with its reason, any pause, and each time the call was given a slot, with its class, rule and runner-up; its start is the call's own call_started entry")
    sx.add_argument("engagement")
    sx.add_argument("call_id")
    sx.set_defaults(func=_sched_explain)
    srp = sched_sub.add_parser("replay", help="rebuild the snapshot behind each dispatch of the call from the journal and run the rule again; exits 0 when every decision is the same, 1 when one differs or the call was never dispatched, 2 when a frame is missing or changed or its rules version is unknown")
    srp.add_argument("engagement")
    srp.add_argument("call_id")
    srp.set_defaults(func=_sched_replay)

    authz_cmd = sub.add_parser("authorize", help="the owner's proof of authorization: make a token, print the record the owner publishes, check it")
    authz_sub = authz_cmd.add_subparsers(dest="authorize_cmd", required=True)
    authz_sub.add_parser("token", help="print a fresh random token for authorization.token").set_defaults(func=_authorize_token)
    rec = authz_sub.add_parser("record", help="print the DNS record or well-known file line the owner publishes for each target")
    rec.add_argument("scope")
    rec.add_argument("--expires", help="the record's expiry, YYYY-MM-DDTHH:MM:SSZ (default: the end of the scope window)")
    rec.add_argument("--summary-out", help="also write the authorization summary here, for the client's optional OpenSSH co-signature")
    rec.set_defaults(func=_authorize_record)
    chk = authz_sub.add_parser("check", help="verify the scope, check every target's proof now, and read each host's security.txt contact")
    chk.add_argument("scope")
    chk.add_argument("--pub", required=True, help="the operator's public key")
    chk.set_defaults(func=_authorize_check)
    cb = authz_sub.add_parser("callback", help="record, signed into the audit chain, the phone callback that confirms or withdraws the letter signer's authority; letter mode runs only while one confirms it")
    cb.add_argument("scope")
    cb.add_argument("--pub", required=True, help="the operator's public key")
    cb.add_argument("--key", required=True, help="the operator's private key")
    # Who confirmed, their title, who called, the number and where it is published never come from the command line,
    # which shell history and process listings keep: they come from --fields-fd, or the terminal asks for each.
    cb.add_argument("--fields-fd", type=_descriptor_number, metavar="N", help="read who confirmed, their title, who called, the number called and where the client "
                    "publishes it from this file descriptor, as one JSON object with exactly the keys confirmed_by, title, called_by, number and "
                    "published_at (0 reads standard input); without it the command asks for each on the terminal")
    cb.add_argument("--when", required=True, help="when the call was made, RFC 3339 with an offset, such as 2026-10-12T09:30:00+00:00")
    cb.add_argument("--channel", required=True, help="voice, video, in_person or other")
    cb.add_argument("--outcome", required=True, help="confirmed or not_confirmed")
    cb.add_argument("--authenticator", choices=("auto", "browser", "usb", "windows"), default="auto", help="how to reach the passkey when the scope lists approvers (default auto)")
    cb.add_argument("--no-passkey", action="store_true", help="sign with the key file alone; only when the scope's approval_signers includes pair")
    cb.set_defaults(func=_authorize_callback)

    osint_cmd = sub.add_parser("osint", help="organization-level OSINT: ask a listed source about a listed subject, and list what was found")
    # Every parser under knight osint refuses without repeating a word (_OsintParser), since that word may be a key.
    # add_parser builds each top-level command's parser from one class, so this one takes its class here; the
    # commands under it take theirs through parser_class.
    osint_cmd.__class__ = _OsintParser
    osint_sub = osint_cmd.add_subparsers(dest="osint_cmd", required=True, parser_class=_OsintParser)
    orun = osint_sub.add_parser("run", help="verify the scope, then ask one source about one subject the scope lists")
    orun.add_argument("--scope", required=True)
    orun.add_argument("--pub", required=True, help="the operator's public key")
    orun.add_argument("--run-id", required=True, help="the run this lookup belongs to; a source that answers 403 or 429 stops for the rest of it")
    orun.add_argument("--source", required=True, help="catalog id of the source, such as crtsh, rdap or mail_posture")
    orun.add_argument("--service", help="the one outside service a program of another maker asks, such as subfinder's; knight osint services lists them, and Knight's own sources take none")
    orun.add_argument("--kind", required=True, help="subject kind: domain, hostname, organization, asn, ip_range, code_org, cloud_account or bucket")
    orun.add_argument("--subject", required=True, help="the subject, as listed under osint.subjects in the scope")
    orun.set_defaults(func=_osint_run)
    oservices = osint_sub.add_parser("services", help="list the outside services a program may ask, who runs each, what it hears and what its terms say, with the hash the signed scope's osint.may_hear holds for it")
    oservices.add_argument("name", nargs="?", help="one service a program of the catalog can ask")
    oservices.set_defaults(func=_osint_services)
    olist = osint_sub.add_parser("list", help="list the candidates and facts in records the audit chain vouches for")
    olist.add_argument("engagement")
    olist.add_argument("--json", action="store_true", help="print the merged candidates, facts and counts")
    _passphrase_option(olist)
    olist.set_defaults(func=_osint_list)
    oq = osint_sub.add_parser("queries", help="list every outbound query recorded, refused, skipped and failed ones included")
    oq.add_argument("engagement")
    oq.add_argument("--json", action="store_true")
    oq.add_argument("--detail", action="store_true",
                    help="also open the fetcher's own text for each failed or skipped question, sealed under the engagement's key")
    _passphrase_option(oq)
    oq.set_defaults(func=_osint_queries)
    okey = osint_sub.add_parser("key", help="keep one sealed API key per source for an engagement, for a source whose lookups run through the broker")
    okey_sub = okey.add_subparsers(dest="key_cmd", required=True, parser_class=_OsintParser)
    # No option takes the key itself: a key on the command line or in the environment stays in shell history and process listings.
    # allow_abbrev is off so a mistyped --key is never taken as --key-fd, whose refusal would repeat the value.
    kadd = okey_sub.add_parser("add", allow_abbrev=False, help="store a source's API key sealed in the engagement the scope names, replacing an earlier one; "
                               "read on a terminal with echo off, or from --key-fd")
    kadd.add_argument("--scope", required=True)
    kadd.add_argument("--pub", required=True, help="the operator's public key")
    kadd.add_argument("--source", required=True, help="catalog id of a source whose profile names a broker")
    kadd.add_argument("--key-fd", type=_descriptor_number, metavar="N",
                      help="with no terminal, read the key from this open file descriptor, which is then closed; one trailing line feed is taken off")
    kadd.set_defaults(func=_osint_key_add)
    klist = okey_sub.add_parser("list", help="list each source's stored key id, as the audit chain names it; no key is opened")
    klist.add_argument("engagement")
    klist.set_defaults(func=_osint_key_list)
    kremove = okey_sub.add_parser("remove", help="remove a source's stored key from the engagement the scope names")
    kremove.add_argument("--scope", required=True)
    kremove.add_argument("--pub", required=True, help="the operator's public key")
    kremove.add_argument("--source", required=True)
    kremove.set_defaults(func=_osint_key_remove)

    mcp_cmd = sub.add_parser("mcp", help="keep one sealed single-use token per token profile tool and MCP server the signed scope lists")
    # The token is a key too, so every parser under knight mcp refuses without repeating a word, as under knight osint.
    mcp_cmd.__class__ = _OsintParser
    mcp_sub = mcp_cmd.add_subparsers(dest="mcp_cmd", required=True, parser_class=_OsintParser)
    mkey = mcp_sub.add_parser("key", help="add, list and remove the token slots of an engagement, one per tool of the token table and server")
    mkey_sub = mkey.add_subparsers(dest="key_cmd", required=True, parser_class=_OsintParser)
    # No option takes the token itself, and allow_abbrev is off so a mistyped --key is never taken as --key-fd.
    madd = mkey_sub.add_parser("add", allow_abbrev=False, help="store a token sealed in the slot of one tool and one server of the engagement the "
                               "scope names, replacing an earlier one; read on a terminal with echo off, or from --key-fd")
    madd.add_argument("--scope", required=True)
    madd.add_argument("--pub", required=True, help="the operator's public key")
    madd.add_argument("--tool", required=True, help="a tool of the token table bound to an MCP server: " + " or ".join(dict.fromkeys(each.tool for each in toolkey.PROFILES if each.tool not in toolkey.TARGET_BOUND)))
    madd.add_argument("--server", required=True, help="the mcp_servers id the token was made for, as the call's foreign_server input will name it")
    madd.add_argument("--key-fd", type=_descriptor_number, metavar="N",
                      help="with no terminal, read the token from this open file descriptor, which is then closed; one trailing line feed is taken off")
    madd.set_defaults(func=_mcp_key_add)
    mlist = mkey_sub.add_parser("list", help="list each token slot's key id and age, as the audit chain names them; no token is opened")
    mlist.add_argument("engagement")
    mlist.set_defaults(func=_mcp_key_list)
    mremove = mkey_sub.add_parser("remove", help="remove the token of one slot from the engagement the scope names")
    mremove.add_argument("--scope", required=True)
    mremove.add_argument("--pub", required=True, help="the operator's public key")
    mremove.add_argument("--tool", required=True)
    mremove.add_argument("--server", required=True)
    mremove.set_defaults(func=_mcp_key_remove)

    _identity_commands(sub)
    _account_commands(sub)
    doc = sub.add_parser("doctor", help="check that this machine is ready to run Knight")
    doc.add_argument("--key", help="also check that this private signing key is owner-only")
    doc.add_argument("--role", choices=doctor.ROLES, default="all",
                     help="the rows this session needs: lanes (the Docker daemon, the lab and the resolvers), re (knight-re), net (knight-net) or all; the machine rows run in every role, and a row outside it reads not checked")
    doc.set_defaults(func=_doctor)

    opa_cmd = sub.add_parser("opa", help="install the Open Policy Agent release the gate runs, checked by its SHA-256")
    opa_sub = opa_cmd.add_subparsers(dest="action", required=True)
    opa_install = opa_sub.add_parser("install", help=f"download OPA {opa.VERSION} for this machine from its GitHub release, or copy it from a file, into $KNIGHT_HOME/bin once its SHA-256 and version check")
    opa_install.add_argument("--from", dest="source", help="a release binary already on this machine, instead of the download")
    opa_install.set_defaults(func=_opa_install)

    lab_cmd = sub.add_parser("lab", help="start, stop and check the bundled lab")
    lab_sub = lab_cmd.add_subparsers(dest="action", required=True)
    _lab_up_parser(lab_sub)
    lab_down = lab_sub.add_parser("down", help="stop the lab and remove its containers")
    lab_down.add_argument("--net", action="store_true", help="stop the lab inside knight-net")
    lab_down.add_argument("--emulate", action="store_true", help="stop the emulate lane's SSH test host alone and remove its keys")
    lab_down.set_defaults(func=_lab_down)
    lab_status = lab_sub.add_parser("status", help="show each lab service's health")
    lab_status.add_argument("--net", action="store_true", help="show the health of the lab inside knight-net")
    lab_status.set_defaults(func=_lab_status)
    demo_cmd = sub.add_parser("demo", help="replay the recorded lab engagement in a fresh temporary Knight home: verify its chain, render, sign "
                              "with a throwaway key and lint both report tiers, and score it against the lab answer key; runs no tool")
    demo_cmd.add_argument("--out", default=demo.DEFAULT_OUT, metavar="DIR",
                          help=f"a new or empty folder for both signed tiers, their signature files and {demo.METRICS} (default {demo.DEFAULT_OUT})")
    demo_cmd.set_defaults(func=_demo)
    net_cmd = sub.add_parser("net", help="the images knight-net loads")
    net_sub = net_cmd.add_subparsers(dest="action", required=True)
    net_images = net_sub.add_parser("images", help="the images knight-net loads in its build phase")
    net_images_sub = net_images.add_subparsers(dest="images_action", required=True)
    net_export = net_images_sub.add_parser("export", help="save every image a knight-net call runs from the lanes daemon, with a manifest sandbox/vm/knight-net.sh build loads")
    net_export.add_argument("--to", help="the folder to write, instead of knight-net-images beside LIMA_HOME, in its parent; sandbox/vm/knight-net.sh build loads only that folder, so --to is for inspection or a different LIMA_HOME, and a folder inside LIMA_HOME is refused")
    net_export.set_defaults(func=_net_images_export)
    re_images = sub.add_parser("re", help="the images knight-re loads").add_subparsers(dest="action", required=True).add_parser(
        "images", help="the images knight-re loads in its build phase").add_subparsers(dest="images_action", required=True)
    re_export = re_images.add_parser("export", help="save every image a reverse engineering call runs from the lanes daemon, with a manifest sandbox/vm/knight-re.sh build loads")
    re_export.add_argument("--to", help="the folder to write, instead of knight-re-images beside LIMA_HOME, in its parent; sandbox/vm/knight-re.sh build loads only that folder, so --to is for inspection or a different LIMA_HOME, and a folder inside LIMA_HOME is refused")
    re_export.set_defaults(func=_re_images_export)
    evidence_cmd = sub.add_parser("evidence", help="seal an engagement's evidence under its own key")
    evidence_sub = evidence_cmd.add_subparsers(dest="action", required=True)
    ev_migrate = evidence_sub.add_parser("migrate", help="make the engagement's evidence key when it has none, seal the records it wrote before it had one, and delete the plaintext no audit chain still needs")
    ev_migrate.add_argument("engagement")
    ev_migrate.add_argument("--scope", required=True, help="the engagement's signed scope")
    ev_migrate.add_argument("--pub", required=True, help="the operator's public key")
    ev_migrate.add_argument("--passphrase-fd", type=int, help="under passphrase custody, read the passphrase from this file descriptor (its first line) instead of asking on the terminal")
    ev_migrate.set_defaults(func=_evidence_migrate)
    _record_check_parser(evidence_sub)
    _engagement_parser(sub)
    data_cmd = sub.add_parser("data", help="what Knight keeps on this machine, by engagement and by data class")
    data_sub = data_cmd.add_subparsers(dest="action", required=True)
    data_status = data_sub.add_parser("status", help="count, per engagement and per data class of the data map, the files Knight keeps and "
                                      "where, by stat alone: no symbolic link is followed, no file under a sealed store or a keys "
                                      "folder is opened, no key is unwrapped, and queue.db is opened read only, which can leave queue.db-shm and an empty "
                                      "queue.db-wal beside it; exit 0 unless the engagement named cannot be one")
    data_status.add_argument("--engagement", help="count this engagement only (default every engagement in the Knight home)")
    data_status.add_argument("--json", action="store_true", help="print the same facts as one JSON object on one line, schema "
                             "knight.data-status/1 (config/schemas/data-status.schema.json)")
    data_status.set_defaults(func=_data_status)
    return parser


def _engagement_hold_release(args: argparse.Namespace) -> int:
    verified = scope.verify(Path(args.scope), Path(args.pub))
    if verified.get("engagement") != args.engagement:
        raise audit.AuditError(f"{args.scope} is for {verified.get('engagement')!r}, not {args.engagement!r}")
    if args.no_passkey and passkey.PAIR not in passkey.approval_signers(verified):
        raise audit.AuditError("this scope does not accept the key file alone; drop --no-passkey")
    listed = [] if args.no_passkey else passkey.approvers(verified)
    entry = audit.release_hold(args.engagement, verified.get("operator"), Path(args.key), Path(args.pub), reason=args.reason, verified_scope=verified, passkey_signer=_signer(args) if listed else None)
    data, signer = entry["data"], entry["data"]["signer"]
    later = data["held"] - 1
    more = f" and the {later} later trigger{'s' if later != 1 else ''} through entry {data['through']['seq']}" if later else ""
    by = f"passkey {t(str(signer.get('name')))}" if signer["kind"] == passkey.WEBAUTHN else "the key file"
    print(f"released the legal hold set at audit chain entry {data['hold_entry']['seq']}{more} on {args.engagement}, signed with {by}; recorded as entry {entry['seq']}")
    if signer.get("counter_warning"):
        print(f"warning: {t(signer['counter_warning'])}", file=sys.stderr)
    return 0


def _cloud_keys_given(engagement: str) -> list[tuple[str, str, int]] | None:
    """accounts.cloud_keys_given, or None when the audit chain cannot be read, whatever the reason."""
    try:
        return accounts.cloud_keys_given(engagement)
    except (audit.AuditError, OSError, UnicodeDecodeError):
        return None


def _cloud_keys_to_end(engagement: str, purged: bool) -> None:
    """Close's last lines: a step by hand for the cloud keys Knight was given, whose life goes on at the provider. Every step is
    printed before the first question, so nothing is lost by whoever stops at one. On a terminal each step is then asked about,
    and one without a yes is said to be still to do. The answers decide nothing and are not recorded, and the engagement is
    closed by then: a chain that cannot be read here is said in fixed words and fails nothing."""
    given = _cloud_keys_given(engagement)
    if given is None:
        print("by hand: the audit chain could not be read again, so Knight cannot name the cloud keys it was given: rotate or delete each one at its provider")
        return
    copy = "close deleted the copy in Knight's own store, and a backup may still hold one" if purged else "Knight's copy may still be on this machine, see NOT purged above"
    steps = [f"rotate or delete {'the key' if count == 1 else f'all {count} keys'} kept under the handle {t(handle)} at {t(provider)}" for handle, provider, count in given]
    for step in steps:
        print(f"by hand: {step}; {copy}, and a key lives on at its provider until it is ended there")
    if not sys.stdin.isatty():
        return
    with contextlib.suppress(KeyboardInterrupt):
        for step in steps:
            if not _confirm(f"Is this done: {step}?"):
                print(f"still to do: {step}")


def _engagement_close(args: argparse.Namespace) -> int:
    from knight import close

    verified = scope.verify(Path(args.scope), Path(args.pub))
    if verified.get("engagement") != args.engagement:
        raise audit.AuditError(f"{args.scope} is for {verified.get('engagement')!r}, not {args.engagement!r}")
    if args.no_passkey and passkey.PAIR not in passkey.approval_signers(verified):
        raise audit.AuditError("this scope does not accept the key file alone; drop --no-passkey")
    listed = [] if args.no_passkey else passkey.approvers(verified)
    out = close.close(args.engagement, verified.get("operator"), Path(args.key), Path(args.pub), verified_scope=verified, passkey_signer=_signer(args) if listed else None,
                      keep_planted=args.keep_planted)
    entry = out.entry
    data, signer = entry["data"], entry["data"].get("signer") or {}
    if out.again:
        print(f"{args.engagement} was closed at audit chain entry {entry['seq']}; ran its purge again")
    else:
        by = f"passkey {t(str(signer.get('name')))}" if signer.get("kind") == passkey.WEBAUTHN else "the key file"
        print(f"closed {args.engagement} at audit chain entry {entry['seq']}, signed with {by}; it stays halted, and reopening it needs a new engagement id")
    for name in out.purged:
        print(f"purged: {name}")
    for name, why in out.failed:
        print(f"NOT purged: {name}: {t(why)}; run knight engagement close {args.engagement} again to finish", file=sys.stderr)
    for step in out.manual:
        print(f"by hand: {t(step)}")
    shred = data.get("shred") if isinstance(data.get("shred"), dict) else {}
    if shred.get("status") == "partial":
        print(f"shred partial: plaintext written from {t(str(shred.get('plaintext_from')))} to {t(str(shred.get('plaintext_to')))}, before its evidence was sealed, may survive in copies")
    else:
        print("shred complete for the rows purged above; what is kept below and what close cannot reach were not shredded")
    if out.reports is not None:
        print(f"kept: the rendered reports in {t(str(out.reports))}, the engagement's deliverable; delete them by hand when they are no longer needed")
    if out.plans is not None:
        print(f"kept: the plans in {t(str(out.plans))}, written by an older Knight and plaintext; they hold the graph each plan "
              "read (hosts, services, pages, headers), so delete them by hand when they are no longer needed. Plans sealed "
              "since lie in the engagement's folder, which is part of the sealed store row: they are gone once that row is purged")
    print("close cannot reach:")
    for row in close.UNREACHED:
        print(f"  {row}")
    if signer.get("counter_warning") and not out.again:
        print(f"warning: {t(signer['counter_warning'])}", file=sys.stderr)
    _cloud_keys_to_end(args.engagement, purged=not out.failed)
    return 1 if out.failed else 0


def _data_status(args: argparse.Namespace) -> int:
    """knight data status: the counter's view (datastatus.py) as text, or with --json as one JSON object on one line,
    ASCII with its keys sorted, holding the same facts. A name that cannot name an engagement is refused (exit 2)."""
    from knight import datastatus

    shown = datastatus.view(args.engagement)
    print(json.dumps(shown, sort_keys=True, ensure_ascii=True) if args.json else datastatus.text(shown), end="\n" if args.json else "")
    return 0


def _engagement_parser(sub: Any) -> None:
    """`knight engagement hold` and `knight engagement close`, in a function of their own so build_parser keeps its length."""
    engagement_cmd = sub.add_parser("engagement", help="an engagement's legal hold and its close")
    engagement_sub = engagement_cmd.add_subparsers(dest="action", required=True)
    hold_cmd = engagement_sub.add_parser("hold", help="the legal hold the audit chain sets on an engagement")
    hold_sub = hold_cmd.add_subparsers(dest="hold_action", required=True)
    hold_release = hold_sub.add_parser("release", help="lift the legal hold standing, naming its triggers and a reason; needs the operator's key, and a passkey when the scope lists approvers")
    hold_release.add_argument("engagement")
    hold_release.add_argument("--reason", required=True, help="why the hold may be lifted; it is kept in the audit chain, which a bundle hands to the client")
    hold_release.add_argument("--scope", required=True)
    hold_release.add_argument("--key", required=True, help="the operator's private key")
    hold_release.add_argument("--pub", required=True, help="the operator's public key")
    hold_release.add_argument("--authenticator", choices=("auto", "browser", "usb", "windows"), default="auto", help="how to reach the passkey when the scope lists approvers (default auto)")
    hold_release.add_argument("--no-passkey", action="store_true", help="sign with the key file alone; only when the scope's approval_signers includes pair")
    hold_release.set_defaults(func=_engagement_hold_release)
    close_cmd = engagement_sub.add_parser("close", help="shred a halted engagement's evidence for good and keep its audit chain; needs the operator's key, and a passkey when the scope lists approvers; run it again to finish a close cut short")
    close_cmd.add_argument("engagement")
    close_cmd.add_argument("--scope", required=True)
    close_cmd.add_argument("--key", required=True, help="the operator's private key")
    close_cmd.add_argument("--pub", required=True, help="the operator's public key")
    close_cmd.add_argument("--authenticator", choices=("auto", "browser", "usb", "windows"), default="auto", help="how to reach the passkey when the scope lists approvers (default auto)")
    close_cmd.add_argument("--no-passkey", action="store_true", help="sign with the key file alone; only when the scope's approval_signers includes pair")
    close_cmd.add_argument("--keep-planted", action="append", default=[], metavar="CALL_ID",
                           help="sign that the canary plant this plant call id started stays on the target, so close does not refuse it as not removed; give it once per plant")
    close_cmd.set_defaults(func=_engagement_close)


def _record_check_parser(evidence_sub: Any) -> None:
    """`knight evidence record-check`, in a function of its own so build_parser keeps its length."""
    check = evidence_sub.add_parser("record-check", help="seal a process check the operator filled in as the engagement's evidence, with one audit chain entry naming its template and hash")
    check.add_argument("engagement")
    check.add_argument("template", help="the process check template's id, as templates/process-check-<id>.md names it")
    check.add_argument("file", help="the filled-in check; a file that is empty, not the template's or still holds a blank is refused")
    check.add_argument("--scope", required=True, help="the engagement's signed scope")
    check.add_argument("--pub", required=True, help="the operator's public key")
    check.set_defaults(func=_evidence_record_check)


def _evidence_record_check(args: argparse.Namespace) -> int:
    from knight import processcheck

    verified = scope.verify(Path(args.scope), Path(args.pub))
    if verified.get("engagement") != args.engagement:
        raise scope.ScopeError(f"{args.scope} is for {verified.get('engagement')!r}, not {args.engagement!r}")
    try:
        entry = processcheck.record(args.engagement, args.template, Path(args.file))
    except (processcheck.ProcessCheckError, OSError) as exc:
        print(f"refuse: {t(exc)}", file=sys.stderr)
        return 2
    print(f"sealed the {t(args.template)} process check {entry['data']['evidence_sha256'][:16]} at audit chain entry {entry['seq']}")
    print("plans recorded before this entry are stale; plan again")
    return 0


def _evidence_migrate(args: argparse.Namespace) -> int:
    import shlex

    from knight import keystore, migrate

    verified = scope.verify(Path(args.scope), Path(args.pub))
    if verified.get("engagement") != args.engagement:
        raise scope.ScopeError(f"{args.scope} is for {verified.get('engagement')!r}, not {args.engagement!r}")
    try:
        out = migrate.migrate(args.engagement, keystore.configured(records.passphrase()), scope=verified)
    except (keystore.KeystoreError, migrate.MigrateError) as exc:
        print(f"refuse: {t(exc)}", file=sys.stderr)
        return 2
    if out.made_key:
        carried = f"; carried its {' and '.join(out.carried)} keys into its writer card" if out.carried else ""
        print(f"made the evidence key of {args.engagement} under {out.custody} custody{carried}")
    if out.closed:
        print(f"{args.engagement} is closed; nothing to seal")
    elif out.entry is not None:
        counts = ", ".join(f"{n} {kind}" for kind, n in out.entry["data"]["sealed"].items() if n)
        print(f"sealed {counts or 'nothing new'}; {out.already} already sealed; recorded evidence_migrated at entry {out.entry['seq']}")
    elif out.migrated_before:
        print(f"{args.engagement} is migrated already; nothing more to seal")
    else:
        print(f"{args.engagement} wrote nothing before its evidence was sealed; nothing to seal")
    for missing in out.missing:
        print(f"MISSING: {t(missing)} is named by the audit chain and was not found; its records cannot be read", file=sys.stderr)
    if out.deleted:
        print(f"deleted {len(out.deleted)} plaintext files every audit chain naming them has sealed")
    for path, why in out.kept:
        print(f"kept {t(path)}: {t(why)}")
    for why in out.unchecked:
        print(f"deleted nothing: the audit chain of {t(why)}", file=sys.stderr)
    if out.orphans:
        print("no audit chain names these plaintext files; delete each by hand once you know nothing needs it:")
        for path in out.orphans:
            print(f"  rm -- {t(shlex.quote(str(path)))}")
    for path in out.excluded:
        print(f"excluded {t(path)} from Time Machine")
    for why in out.not_excluded:
        print(f"NOT excluded from Time Machine: {t(why)}; run: tmutil addexclusion on it", file=sys.stderr)
    if out.deleted:
        print("backups made before today may still hold these records in plaintext")
    return 1 if out.missing or out.unchecked or out.not_excluded else 0


# The signals that end a call as Ctrl+C does: a supervisor's stop and a closed terminal.
UNWINDING = (signal.SIGTERM, signal.SIGHUP)


def _interrupt(signum: int, frame: object) -> None:
    """Raise the KeyboardInterrupt Ctrl+C raises, naming the signal, so every `finally` on the way out runs."""
    raise KeyboardInterrupt(signal.Signals(signum).name)


def _unwind_on_signals() -> dict[int, Any]:
    """Make a termination or hangup signal unwind the command as Ctrl+C does; return the handlers it replaced.

    A call's guard is then removed on the way out, and the dispatcher sets the run stop (dispatch.py). Only the main
    thread can take a handler, so a command run on another thread changes none. A signal the caller set to be ignored
    stays ignored, so `nohup knight run` outlives a closed terminal as nohup means it to. No process group is made for
    the docker commands Knight runs.
    """
    if threading.current_thread() is not threading.main_thread():
        return {}
    return {sig: signal.signal(sig, _interrupt) for sig in UNWINDING if signal.getsignal(sig) != signal.SIG_IGN}


# The errors main prints as its one refusal line and turns into exit 2 (ci.ERROR for knight ci).
REFUSALS: tuple[type[Exception], ...] = (anchor.AnchorError, scope.ScopeError, services.ServiceError, approval.ApprovalError, lab.LabError, profile.ProfileError, run.RunError, run.NetStampError, parse.ParseError, audit.AuditError, graph.GraphError, findings.FindingError, plan.PlanError, decision.DecisionError, schedjournal.JournalError, batch.BatchError, images.ImageError, passkey.PasskeyError, authorize.AuthorizationError, callback.CallbackError, estimate.EstimateError, osint.OsintError, daemons.DaemonError, guard.GuardError, records.RecordError, verifier.VerifierError, VerifyError, reconcile.ReconcileError, report.ReportError, demo.DemoError, joust.JoustError, defender.DefenderError, toolkey.ToolKeyError, accounts.AccountError, artifacts.ArtifactError)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    # `knight findings ENGAGEMENT` lists; `knight findings reject ...` rejects and `knight findings repositories ...` says
    # where to look, `knight findings confirm ...` confirms, and
    # `knight findings -- reject` lists an engagement named reject.
    if argv[:2] == ["findings", "reject"]:
        args = _findings_reject_parser().parse_args(argv[2:])
    elif argv[:2] == ["findings", "repositories"]:
        args = _findings_repositories_parser().parse_args(argv[2:])
    elif argv[:2] == ["findings", "confirm"]:
        args = _findings_confirm_parser().parse_args(argv[2:])
    else:
        try:
            args = build_parser().parse_args(argv)
        except SystemExit as exc:
            # knight ci keeps 2 for a finding at or above --fail-on, so its usage errors exit 1.
            if argv[:1] == ["ci"] and exc.code == 2:
                return ci.ERROR
            raise
    # The kill switch takes no handlers: a signal turned into an interrupt would cut its sweep short, and the daemons
    # it had not reached yet would keep their containers.
    previous = {} if getattr(args, "command", None) == "halt" else _unwind_on_signals()
    # One passphrase source for the whole command, read once from its descriptor when it names one.
    records.passphrase_from(getattr(args, "passphrase_fd", None))
    try:
        # A KNIGHT_HOME that is not an absolute path is refused here for every command but the kill switch, before any
        # of them reads a setting or state through it (daemons.config_path included). The halt still halts: in the
        # pinned folder of a trusted anchor, or in ~/.knight, which _halt reports (paths.py home_fallback).
        if args.command != "halt":
            problem = paths.home_problem()
            if problem is not None:
                raise paths.HomeError(problem)
        # knight demo refuses an anchored machine in its own fixed words before the edition check reads the home,
        # whose refusal there would name the pinned folder and tell the reader to point the Knight home at it.
        if args.command == "demo":
            demo.refuse_anchored()
        # MODE-01: an unbuilt edition refuses every command but the kill switch, doctor, which shows the row, and the
        # anchor commands, which read the anchor themselves and must run while it pins another folder or is unsafe.
        if args.command not in ("halt", "doctor", "anchor"):
            passkey.edition()
        return args.func(args)
    except REFUSALS as exc:
        print(f"refuse: {t(exc)}", file=sys.stderr)
        # knight ci keeps 2 for a finding at or above --fail-on; a refusal to start, such as the edition's, exits 1.
        return ci.ERROR if args.command == "ci" else 2
    finally:
        records.passphrase_from(None)
        # The handlers the command found come back once it returns; one not set from Python cannot be put back.
        for sig, handler in previous.items():
            if handler is not None:
                signal.signal(sig, handler)


if __name__ == "__main__":
    sys.exit(main())
