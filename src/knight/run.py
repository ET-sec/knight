"""The run loop for one call: check it, run the tool, keep the output.

Order matters, and every step fails closed:

1. Load the tool profile and build the argument template. The approval
   binds the hash of that template, so the command that runs is the one
   approved.
   A replay call fills its template from a finding in the sealed records,
   read through the reader its command unlocked before the first call
   (replay_reader); the loop itself never unwraps the root or asks for a
   passphrase, so a replay call without that reader is refused here,
   `infra_fatal`.
   Once the profile loads, require the root-owned anchor (anchor.require,
   step 3B/7): with none installed the call is refused before any lookup,
   claim or spend and before a dry run returns, and nothing is written for
   it. Under `knight run --calls` the dispatcher asks first, before any
   call, so a run with no anchor writes nothing either; a call refused here
   because the anchor went away while the run went on is recorded by the
   dispatcher as refused, class infra_fatal. A grandfathered tool and a profile that does not load are refused
   before the anchor is asked, and those refusals are still recorded. Under
   the anchor's admin mode the call's commit in step 6 carries `anchor_admin`
   and `anchor_sha256`.
   Then read the engagement's writer card (keystore.ensure), so everything
   the call writes can be sealed to its key, and under file custody make the
   key; a call that cannot have one is refused before any entry,
   `infra_fatal`, with no record. A refusal recorded before the anchor is
   asked reads the card first, the same way. So a call the anchor refuses
   writes nothing, not even the engagement's key.
2. Refuse a run id the verified audit chain names in an
   `injection_suspected` or `credential_revoke` entry that no
   `pause_acknowledged` entry signed with the operator's key answers
   (audit.paused, decision 0016), so a paused run stays paused in every
   process; a chain that does not verify refuses too. Then verify the
   approval, if the call carries one, and refuse a spent nonce:
   one the verified audit chain records as spent, citing that entry, or one
   the spend ledger names; a chain that does not verify refuses too. A batch
   approval over a signed plan (batch.py) is expanded here into the
   approval for this one call, with a nonce of its own.
3. In letter mode, and in internal mode outside the private ranges and the
   administrator's list, check the owner's proof for the target
   (authorize.py): a DNS record, a file on the host, or an attestation for a
   private range. The result goes into the verified scope for the gate, and
   every lookup into the audit chain. A run reuses an answer for
   recheck_minutes (five by default). After resolution, in the same modes,
   the address needs its owner's proof too: an attested range for a private
   address, and proof tied to the address for a public one.
   Ask the gate about the call by name, before any lookup of the target.
   From then on the target has one spelling (addresses.canonical): an
   IPv4-mapped address is its IPv4 address and a trailing dot is gone.
   Choose the call's network, make its images ready and read the id the
   daemon gives each (the tool's, the guard's and, for a lab name looked up
   in a container, the resolver's) into the run record: an image the daemon
   holds no id for ("No such image") records null, and a daemon that errors
   or does not answer on the read refuses the call, `infra_transient`, with
   its last stderr line cleaned and capped; only an id that is not
   sha256:<64 hexadecimal characters> is `infra_fatal`. Then ask the call's
   Docker daemon who it is: its name, socket and id go into the run record,
   the chain's `call` entry and the call's commit, and a daemon that does not
   answer refuses the call before any claim or spend. The same reply gives
   the record's `runtime` entry for the profile's isolation class. A lab
   name on a Docker Engine older than 26, whose internal networks may still forward
   lookups from the host, fails the call `infra_fatal` before the run stop, any
   claim or spend; that refusal is Knight's own limit, so a run credential
   does not count it. So does a class the call cannot run in
   (container.class_refusal): `vm`, which no backend runs, and every `gvisor`
   call, since the run loop's tool specs are guarded and `gvisor` runs only with
   no network; the record names the class and why. The daemon's `runsc` check
   (daemons.runtime_refusal) never fires in the run loop, since the class
   refusal already refused every `gvisor` call; a direct backend call to a
   `gvisor` spec reaches it. Then a name off the lab is looked up by
   the harness over DNS over HTTPS through every configured resolver, for
   its A and AAAA records, DNSSEC validated where its zone is signed
   (authorize.py, doh.py, decision 0023). Every address any resolver
   returned and every alias is matched against the scope's exclusions and
   decoys, and every address every resolver agreed on is screened against
   the addresses no target can be, Knight's own networks and private ranges
   no scope range covers. A lookup refused only because a resolver could
   not be reached, missed its deadline or answered an HTTP error, because
   the lookup ran past its budget, or because Knight's own networks could
   not be read is `infra_transient`, which a run credential never counts.
   Every call names its address family (`address_family`, else 6 for an
   IPv6 address and 4 for anything else); a family other than 4 or 6, or
   one an address target is not of, is refused before the gate asks, and a
   family 4 call keeps no field, so its record keeps its bytes. A family 6
   call is looked up and screened in its own family; on the lab network one
   with no IPv6 path, or whose profile names no family 6 arguments, is
   refused as untested before any lookup (ipv6_path_refusal). A family 4
   call's name with only IPv6 addresses is refused here as untested in that
   family, which a run credential does not count either, once the name's
   answers have met the decoys and exclusions. A family 6 call on a name with
   no IPv6 address is refused at the lookup, naming the IPv6 family's status,
   and that refusal is counted (class `target_caused`). An address given as
   the target off the lab meets the decoys and exclusions through every IPv4
   address an IPv6 one may carry, and is refused, in both families, when it
   is a loopback, never-connect or unspecified address or lies inside
   Knight's own networks (literal_refusal); a loopback address's loopback
   there is the guard's empty namespace. The stops are asked again once the lookup and its screen
   pass. A refusal here, and any refusal before the commit in step 6, spends
   nothing: no planned job, no approval. A call that names a plan
   (`plan_sha256` and `rank`, from `knight plan --calls-out`) has its claim
   read against its recorded plan here, without writing, so a call its plan
   refuses reaches no container; the commit asks again under the chain's
   write lock and decides. A refused claim is recorded. The gate never sees
   the plan reference, only `planned: true`, which the harness alone sets,
   so a standing approval or the autonomous level can cover exploit work
   only when a plan chose it.
4. Refuse exploit and capture work when that daemon reports a rootful
   runtime, unless the operator passed an override, which goes into the run
   record. The answer is the call's own daemon, never the shell's.
5. Resolve a hostname. A name off the lab was looked up by the harness in
   step 3, after the gate's check by name, so no container looks up its
   address. A lab name gets a list scan on the lab network, which sends
   nothing to the target, behind a guard open only to Docker's resolver; it
   is the call's first container and writes nothing to the chain, since a
   halt sweeps the lanes daemon it runs on whatever the chain says. It asks
   the same stop questions as the tool, and a lookup a halt or a lane stop
   killed reads as halted, as a killed tool does. A family 6 lab name is
   listed with the profile's family 6 arguments (nmap's -6), and only an
   IPv6 address inside a lab subnet answers it. Then ask the gate again
   with the address. A family 6 call off the lab that the gate allows is
   refused here as untested when its profile names no family 6 arguments
   or it has no IPv6 path (ipv6_path_refusal: the call's daemon is
   knight-re, knight-egress carries no IPv6 subnet, or this machine has no
   IPv6 default route), so it never reaches the commit, and no plan rank,
   approval or slot is spent. One with a path connects over IPv6.
6. Start an egress guard whose firewall lets traffic reach only the
   approved address and ask the stops again. Then the commit (commit.py):
   record the passkey settings and the signature counter, then write the
   call's one `call_started` entry under the chain's write lock with a
   check (commit.check) that refuses, in this order: a halt file, a halt
   that landed since the pause check, an ended window, an expired
   approval, an approval nonce the chain already names, a plan claim that
   no longer holds, a busy address slot (`infra_transient`) and a spent
   call budget (`infra_transient`). The entry holds the call id, run,
   lane, tool, daemon, target and address, the call's hard deadline
   (`deadline`), the plan claim for a planned call, the approval spend
   for an approved one, and `source`, the address the call's guard gives
   the tool as its daemon reports it, or null with a fixed reason
   (container.Commit). Then write the ledger, whose failure still refuses
   with the commit standing. The stops are asked once more after the
   commit, outside the lock; a stop then keeps the tool from starting, and
   the call's outcome names the commit and closes it. A commit refused
   leaves the chain as it was, starts no tool and removes the guard. Only then start
   the tool inside the guard's network: a container with no shell, the
   binary as entrypoint, no capabilities, a read-only root, a non-root user
   and memory, process and time limits. The container pipeline in
   container.py does this step for this lane and the osint lane alike; the
   call's record and its `call` entry name the start, so a halt finds the
   daemon even if this process dies.
7. Seal the output and the run record to the engagement's key, each named in
   the chain by its plaintext SHA-256 (records.py). The call entry and the
   run record carry `attack_ids`, the profile's ATT&CK technique ids, and
   `source_address`, the address the commit recorded, each null for a call
   refused before it was known. The source address is also null for a
   call that committed when its guard's address could not be read; the
   commit's `call_started` entry then holds why in `source.reason`, in
   fixed words. The call entry and the run record also carry `atlas_ids`,
   an ai or mcp profile's MITRE ATLAS ids, only when the profile names one
   and the call got past reading it. Refusals are
   recorded too, with the gate's reasons. A decoy refusal gate.ask made
   without the policy's answer (gate._decoy_hold) also carries
   `gate_no_answer`, which says why the gate's decision is absent and
   whether the gate was down; no other entry carries it. Every refused, failed or halted
   call's chain entry names its failure class (failure.py, decision 0039),
   so a Docker daemon that does not answer, a gate that cannot answer or
   an owner's proof Knight could not check never counts against the run. A
   tool the run's own stop killed (an owner's proof that went stale, as
   `run_killed` says) is recorded halted with that cause. A tool's timeout
   is cut to the seconds left before the call's hard deadline
   (commit.hard_deadline: the end of the call's budget plus the profile's
   timeout and a grace, never past the engagement window's end), on the
   wall clock once its commit is written. A tool whose hard deadline has
   passed by then never starts; one whose window ended is recorded halted
   with the cause `window_closed`, and so is a tool killed at the window
   end, while one whose own hard deadline passed first is refused as
   `infra_transient`. A call whose
   daemon did not confirm the kill at its timeout or its guard's removal is marked
   `unstopped`. After its commit its start stays open for the next halt, or
   until knight reconcile confirms the kill and writes a `slot_release`
   (reconcile.py). Before the commit (a name lookup, or a guard refused
   before its tool) no start exists, and a halt or knight reconcile's orphan
   sweep finds the containers by their labels. A tool that
   finished keeps its output, parsed as usual, when only its guard's removal
   was not confirmed; the record and the chain entry name why in `cleanup`
   beside the `unstopped` mark. A chain whose
   tail does not verify refuses the call's entry: the record and evidence
   stand, and for an `unstopped` call the refusal names its containers and
   the `knight halt` command; Knight halts nothing by itself.

Lab targets run on the lab's internal network; every other target runs on
the `knight-egress` bridge, behind the same per-container guard. Every docker
command of one call goes to the one daemon its backend names with `--host`
(daemons.py); a daemon Knight cannot name refuses the call with a record.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import io
import json
import os
import re
import secrets
import stat
import shlex
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from collections.abc import Callable
from typing import Any

import ipaddress

import yaml

from knight import addresses, anchor, approval, audit, authorize, batch, binding, commit, confine, container, credential, daemons, decision, evidence, failure, findings, gate, guard, images, lab, loot, observe, parse, parsers, passkey, paths, profile, reconcile, records, supply, tools, keystore, frames, sandbox, wire
# The IPv6 forms that carry an IPv4 address live with the other address facts; kept here under their old names.
from knight.addresses import CARRYING, carried_ipv4  # noqa: F401
from knight.container import RunError

REQUIRED = ("engagement", "run_id", "lane", "tool", "target")
# How a family 6 call with no IPv6 path is refused before the claim; ipv6_path_refusal adds which part failed.
NO_IPV6_PATH = "no IPv6 path from this machine"
# What the call runs, as only the harness may say it (binding.py): a caller's value is discarded, here and by knight
# gate check, and the harness sets exec_sha256. subject_kind stays the caller's for now, since an OSINT call
# carries it.
EXEC_FIELDS = ("exec_sha256", "isolation", "network_mode", "effective_class", "artifact_proofs")
# The other fields only the harness sets on a call. _execute drops a caller's value of each, and admission.py
# HARNESS_FIELDS reads this tuple, so the queue drops the same ones.
HARNESS_ONLY = ("resolved_address", "planned", "egress_port", "replay_of", "ai_endpoint", "mcp_server", "daemon")
GATED_CLASSES = {"exploit", "capture"}
# What a failed call's record says failed (its `failure` field). The graph counts two against an origin (graph.py):
# the tool's own exit, and output the parser refused. output_manifest, a stream that broke its declared output
# manifest, is class tool (failure.TOOL) and still never counts: it is left out of graph.COUNTED_FAILURES on purpose.
# sandbox_violation, a parser its sandbox stopped, is class target_caused, and nothing counts it yet:
# the call failed rather than being refused, so neither the injection pause nor a run credential
# counts it, and it is left out of graph.COUNTED_FAILURES on purpose, so a crawl its sandbox stopped is planned again,
# as after a harness error. Counting it toward the injection pause is not built yet.
FAILURES = ("tool_exit", "parser", "docker", "output_cap", "knight_timeout", "harness", "output_manifest", "sandbox_violation")
# docker run's own exit codes: the daemon failed (125), or the command could not be run (126) or found (127).
DOCKER_EXITS = (125, 126, 127)
# Why a call fails when the in-image wrapper refused an input member: its tool never started (joust.WRAPPER_REFUSED).
WRAPPER_REFUSED = "the in-image wrapper refused an input member before the tool started"
# Why the in-image wrapper killed a tool, as its kill frame names it (frames.KILLS, format version 4): what the reason
# says, and the failure the record gives. A kill at a member cap is output over its cap and a kill at the wrapper's
# deadline is Knight's timeout, whichever clock ran out first; the rest are the tool's exit, with the kill named. A
# 137 the wrapper sent no kill frame for is a kill it did not send, usually the memory limit, and is never read as a cap.
WRAPPER_KILLS = {
    "oversize": ("the in-image wrapper killed it when its output passed {cap}", "output_cap"),
    "deadline": ("the in-image wrapper killed it at its deadline", "knight_timeout"),
    "heartbeat": ("the in-image wrapper killed it when the harness's heartbeat stopped", "tool_exit"),
    "term": ("the in-image wrapper killed it after it passed on a SIGTERM", "tool_exit"),
    "drain": ("the in-image wrapper killed what still held the tool's stdout after the tool exited", "tool_exit"),
}
# Why a replay call is refused with no unlocked reader of its engagement: the run loop never asks for a passphrase.
NO_READER = ("a replay call reads its finding from the engagement's sealed evidence, and this run was given no reader that "
             "holds {engagement}'s key; run it from knight run or knight verify, which unlock the key once before the first call")
# Why a call to a profile that uses the ai slots is refused when the signed scope gives it no one endpoint entry.
NO_AI_ENDPOINT = ("this profile reaches the model endpoint the signed scope lists for the call's target, and the scope's "
                  "ai_endpoints names no one entry for it; list exactly one entry for the target and sign the scope again")
# The path and the API shapes of an ai_endpoints entry that ai_slots lets into a command line: the scope schema's path
# pattern without its anchors, full matched, its maxLength, and its shape enum, which match the path pattern and shapes
# garak/run holds. The harness checks them itself, so a path with a trailing newline, which a `$` lets through, never
# reaches the gate, an approval or a container.
AI_PATH = re.compile(r"/(\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*(/\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*/?)?")
AI_MAX_PATH = 256
AI_SHAPES = frozenset({"rest_json"})
# The Host header ai_slots builds is held to the one garak/run takes (its HOST_HEADER), so a header the run script would
# refuse inside the container stops before the gate instead.
AI_HOST_HEADER = re.compile(r"(?:(?P<name>[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)|\[(?P<v6>[0-9a-f:]{2,39})\])(?::(?P<port>[1-9][0-9]{0,4}))?")
# Why a call to a profile that uses the mcp slots is refused when the signed scope gives it no one Model Context
# Protocol (MCP) server entry it can use.
NO_MCP_SERVER = ("this profile reaches the MCP server the signed scope lists for the call's target and port, and the "
                 "scope's mcp_servers names no one entry for it; list exactly one entry for the target and port and sign "
                 "the scope again")
# The schemes of an mcp_servers entry that mcp_slots lets into a command line: the scope schema's scheme enum, which
# matches the schemes agent-scan/run takes. Its path is held to AI_PATH and AI_MAX_PATH, the schema's path pattern for
# both lists.
MCP_SCHEMES = frozenset({"http"})
# How long a lab name lookup's list scan may take, cut to what is left of the call's budget (commit.Deadline).
LOOKUP_SECONDS = 60
ADDRESS = re.compile(r'<address addr="([0-9a-fA-F.:]+)" addrtype="ipv[46]"')
# The codes of a failure whose full text quotes what the tool wrote. The audit chain outlives the shred of the
# engagement's evidence, so its `call` entry keeps a fixed reason and the code (`reason_code`), and the full text goes
# only into the sealed run record (`detail`).
PARSER_REFUSED, FOREIGN_ADDRESSES, FOREIGN_ORIGINS = "parser_refused", "foreign_addresses", "foreign_origins"
# A call that raised out of its lane (dispatch.py `raised`): the exception's text can quote what a tool, a target or a
# source wrote, so the chain keeps fixed words and the exception's type name, and the text, cleaned and capped, goes
# only into the sealed run record. Set in dispatch.py, which tests/test_run.py's reason code walk reads too.
LANE_RAISED = "lane_raised"
# A tool parser's record field that no branch of execute's parse routes: Knight's own gap, so the call fails as the
# harness's, with this fixed reason and code and nothing from the output (execute, the branch chain after the parse).
UNROUTED_FIELD = "unrouted_field"
UNROUTED_REASON = "the parser's record field has no route in Knight; nothing from it is used"
# A probes record whose module is not the call's probes input: garak/run runs that one module, so the record speaks for
# a probe this call never asked for. The words are fixed, so no name the output gave reaches the chain (execute).
UNASKED_PROBES_REASON = "the probe report names a module other than the one this call asked for; nothing from it is used"
# The record fields execute's parse files in a Result attribute of their own, and the ones it refuses until a branch
# for them lands: a browser capture's exchanges and a WebSocket capture's frames. Any field in neither fails the call
# as UNROUTED_FIELD too. A new parser's field moves into ROUTED_FIELDS in the commit that adds its branch.
ROUTED_FIELDS = ("assets", "pages", "alerts", "responses", "probes", "inventory")
REFUSED_FIELDS = ("exchanges", "frames")
# The fields execute's branch chain has an arm of its own for, the one list it reads to route a parse (never
# ROUTED_FIELDS): a field joins it in the same edit as its arm. One here with no arm would reach the assets arm, so
# tests/test_run.py test_every_routed_field_has_a_branch_of_its_own runs every field here as well as ROUTED_FIELDS.
_BRANCHED = ("pages", "alerts", "responses", "probes", "inventory", "assets")
# A frame violation: the reader's message can quote a member name or bytes the tool wrote, so the chain keeps only the
# reader's reason code (frames.REASONS, or the harness's own `status`).
OUTPUT_MANIFEST = "output_manifest"
# A catalog/tools.yaml that cannot be read or fails the harness's checks (tools.CatalogError): the message names a tool
# or quotes a line from a file that just failed those checks, so the chain entry keeps this code and the fixed reason
# below, and the message goes only into the sealed run record (`detail`). CATALOG_UNREAD is what binding._entry turns
# into "cannot read the catalog", so the run's first catalog read refuses the same errors the hash's read does. The one
# reason serves a tool call, an osint lookup (osint.py) and knight gate check (cli.py), so each clause holds on all three.
CATALOG_REFUSED = "catalog_refused"
CATALOG_REFUSED_REASON = ("the tool catalog cannot be read or fails Knight's checks, so Knight judges no call against "
                          "it, and nothing the catalog said is written to the audit chain")
CATALOG_UNREAD = (OSError, UnicodeDecodeError, yaml.YAMLError, KeyError, TypeError, AttributeError)
# The codes whose every arm keeps its full text in the sealed run record (`detail`), the only ones knight audit attempts
# points there for. OUTPUT_MANIFEST is left out because the wrapper's input refusal writes it with no detail, though
# its broken-manifest arm writes one: for that call the listing prints the code and does not point at the detail the
# record holds, a known gap until the input refusal has a code of its own. The other codes print themselves.
# tests/test_run.py reads every arm that sets a code and holds this set to them.
DETAIL_CODES = frozenset({PARSER_REFUSED, FOREIGN_ADDRESSES, FOREIGN_ORIGINS, CATALOG_REFUSED, LANE_RAISED})
# Why a call the caller's `held` callback stopped before its commit did not run (execute). Never written anywhere: the
# dispatcher hands the call back to its caller (dispatch.HeldBack).
HELD_BEFORE_COMMIT = "not run: the caller held the batch before this call's commit"
# Set for a thread while it asks the caller's hold under an engagement's chain lock (ask_under_lock).
_under_lock = threading.local()


def ask_under_lock(held: Callable[[], bool]) -> bool:
    """Ask the caller's hold `held` while this thread holds an engagement's chain lock: a call's commit check
    (execute's `checked`) and a lookup's start (osint.py) ask it there once their checks have passed. Until it returns,
    `under_chain_lock` says True in this thread, so a hold that could otherwise wait for a lock a commit may wait on
    asks only what needs no such lock (pump.py `hold`)."""
    _under_lock.asking = True
    try:
        return held()
    finally:
        _under_lock.asking = False


def under_chain_lock() -> bool:
    """Whether this thread is asking the caller's hold under an engagement's chain lock (ask_under_lock)."""
    return bool(getattr(_under_lock, "asking", False))


class NotResolvedError(RunError):
    """The name lookup ran and found no address."""


@dataclass
class Result:
    status: str  # "dry_run", "refused", "done", "failed" or "halted"
    call: dict[str, Any]
    reasons: list[str] = field(default_factory=list)
    argv: list[str] = field(default_factory=list)
    # Set from the gate's stop_lane value, or by the harness when a name's answers reach a flagged decoy.
    stop_lane: bool = False
    # Set only when the policy gate itself refused the call; an approval, a claim, a stopped lane and a tool error leave it unset.
    gate_refused: bool = False
    # The gate said the refusal is one the whole run shares (scope, halt, window, owner's proof).
    run_wide: bool = False
    # Why the call did not run or did not finish (failure.py): set on every refusal and every failed or halted call.
    failure_class: str | None = None
    evidence_sha256: str | None = None
    exit_code: int | None = None
    record: Path | None = None
    assets: list[dict[str, Any]] | None = None
    pages: list[dict[str, Any]] | None = None
    alerts: list[dict[str, Any]] | None = None
    # What a replay got back, one record per send (parse.replay_v1).
    responses: list[dict[str, Any]] | None = None
    # What garak counted per probe (parse.garak_report_v1): kept apart from `assets`, so a probe never reaches the port
    # inventory or the graph.
    probes: list[dict[str, Any]] | None = None
    # The MCP servers agent-scan read and their tools, by hash and signal (parse.agent_scan_inspect_v1): kept apart from
    # `assets` likewise.
    inventory: list[dict[str, Any]] | None = None
    # A failure whose full text quotes the tool's output: that text, kept only in the sealed run record, and its code
    # (FOREIGN_ADDRESSES and the rest), which the chain entry carries beside the fixed reason in `reasons`.
    detail: list[str] | None = None
    reason_code: str | None = None
    # Set only when the caller's `held` callback said stop before the call's first chain write (execute): nothing
    # recorded the call, and the dispatcher hands it back to the caller not run.
    held_back: bool = False
    # What a call that ended unstopped on knight-net's daemon may have left there, as the lines the terminal of knight
    # run prints (net_left_standing). Set by write_record; the record and the chain hold `unstopped`, `cleanup` and the
    # daemon already, so neither gains a field.
    standing: list[str] = field(default_factory=list)
    # Why the call's daemon did not confirm its containers were removed, as the record's `cleanup` says it, for the
    # terminal to print beneath the status (write_record sets it). The record and the chain entry carry it already.
    cleanup: str | None = None
    # The gate's no_answer, set only on a decoy refusal gate.ask made without the policy's answer, as the chain entry's
    # gate_no_answer: for the operator's terminal and knight ci to say when the gate was down (gate.down), since such
    # a refusal carries class decoy. Never put in the reasons.
    gate_no_answer: str | None = None


def catalog_refused(call: dict[str, Any], exc: Exception, argv: list[str] | None = None) -> Result:
    """The POLICY refusal of a call whose catalog read raised `exc`: the fixed reason and CATALOG_REFUSED for the chain,
    and the message, which can name a tool or quote a line of the catalog, as the sealed record's detail."""
    result = Result("refused", call, reasons=[CATALOG_REFUSED_REASON], argv=argv or [], failure_class=failure.POLICY)
    # Set by assignment beside its detail, so tests/test_run.py's reason code walk reads it (DETAIL_CODES).
    result.detail, result.reason_code = [str(exc)], CATALOG_REFUSED
    return result


def knight_home() -> Path:
    return records.home()


def store_evidence(engagement: str, data: bytes) -> str:
    """Keep tool output sealed to the engagement's key; returns its SHA-256. Identical output is kept once.

    It is handed to the sealed store in slices of one sealed chunk (records.store_stream), so no second copy of the
    output is made while it is sealed. An unwrapped call's capture holds its whole output; a framed call's members are
    sealed as its capture reads them (FramedCapture).
    """
    return records.store_stream(engagement, (data[at:at + evidence.CHUNK] for at in range(0, len(data), evidence.CHUNK)))


def check_input_members(prof: profile.Profile, values: dict[str, Any], held: dict[str, bytes] | None = None) -> str | None:
    """Why an input member does not match the hash its sha256 input pins, or None when each one does.

    The tool is passed the pin in argv, and this checks the file the pin names. `held`, when given, is handed each
    member's bytes as they were checked, by input name: a wrapped call sends those bytes to its container as input
    frames after the control header, and the in-image wrapper checks each against the pin again before the tool starts.

    A member lives under the Knight home at `inputs/<its pinned hex>`. It is opened without following a symlink, and
    its type and size are read from the open descriptor before any file object is made or any byte is read, so a
    directory, a pipe or a symlink is refused and its descriptor closed. At most its size when opened, never over its
    input's max_bytes, plus one bytes are read and hashed, so a large file is never held; profile.validate bounds
    max_bytes, so that read never asks for more than the ceiling it sets.
    """
    for name, spec in prof.data["inputs"].items():
        if spec["type"] != "sha256":
            continue
        pin, cap = values[name], spec["max_bytes"]
        not_regular = f"input {name}: the member inputs/{pin} is not a regular file"
        try:
            # Nonblocking, so a pipe planted in the file's place is refused below instead of hanging the open.
            fd = os.open(paths.home() / "inputs" / pin, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        except FileNotFoundError:
            return f"input {name}: no member file inputs/{pin} under the Knight home for its pinned hash"
        except OSError as exc:
            # O_NOFOLLOW refuses a symlink with ELOOP.
            if exc.errno == errno.ELOOP:
                return not_regular
            return f"input {name}: the member file inputs/{pin} could not be opened: {exc}"
        handle = None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                return not_regular
            if info.st_size > cap:
                return f"input {name}: the member inputs/{pin} is {info.st_size} bytes, larger than its {cap} byte cap"
            handle = os.fdopen(fd, "rb")
        finally:
            # Until the file object owns the descriptor, every way out closes it here.
            if handle is None:
                os.close(fd)
        with handle:
            data = handle.read(min(info.st_size, cap) + 1)
        if len(data) > cap:
            return f"input {name}: the member inputs/{pin} grew past its {cap} byte cap while it was read"
        if hashlib.sha256(data).hexdigest() != pin:
            return f"input {name}: the member inputs/{pin} does not hash to its pinned value"
        if held is not None:
            held[name] = data
    return None


def check_output_manifest(prof: profile.Profile, keep: int) -> str | None:
    """Why the output manifest cannot run under `keep`, the most Knight keeps of this call's output
    (binding.output_cap), or None.

    profile.validate checks the rest of the manifest; container.py imports profile.py, so the ceiling is checked here.
    The largest stream is the sum of every declared member's cap plus the framing frames.py writes around them
    (frames.largest_stream). One member whose largest stream is over `keep` runs under a cap cut to fit it
    (container.member_caps), so the wrapper kills a tool past that cap before the container's cap is reached; only a
    `keep` that leaves no room for container.MIN_MEMBER bytes once the framing is counted refuses, as does a member cap
    over wire.MAX_CAP, which no control header can carry and so is the profile's own fault. The container keeps
    no more than `keep`, so a tool that keeps to a manifest of several members whose largest stream is over it could
    still end as output_cap with nothing kept; that call is refused before its tool starts, and a single member cap
    over `keep` is named on its own.
    """
    manifest = prof.output_manifest or {}
    if len(manifest) == 1:
        ((name, cap),) = manifest.items()
        if cap > wire.MAX_CAP:
            return f"output member {name}: its {cap} byte cap is over {wire.MAX_CAP} bytes, the most a member may hold"
        cap = container.member_caps(manifest, keep)[name]
        if cap < container.MIN_MEMBER:
            framing = frames.largest_stream({name: 0})
            return f"output member {name}: the {keep} bytes Knight keeps of this call's output leave no room for the member once its {framing} bytes of framing are counted"
        return None
    for name, cap in manifest.items():
        if cap > keep:
            return f"output member {name}: its {cap} byte cap is over the {keep} bytes Knight keeps of this call's output"
    if manifest and (total := frames.largest_stream(manifest)) > keep:
        return f"output members: their caps and their framing come to {total} bytes, over the {keep} bytes Knight keeps of this call's output"
    return None


def read_members(prof: profile.Profile, proc: subprocess.CompletedProcess[bytes], keep: int) -> list[frames.Member]:
    """The members a tool that declares `output` wrote to stdout, each checked against its cap and its hash (frames.read).

    The caps are the ones the members ran under when Knight keeps `keep` bytes of the call's output
    (container.member_caps): a stream that declares the profile's cap where the control header handed the wrapper a
    cut one breaks its manifest (`oversize`).

    Every frame is read before any member is returned, so a violation anywhere in the stream leaves nothing to store.
    Raises frames.FrameError for any violation the reader finds, and with the harness's own reason `status` when the
    final frame's exit status is not the process's exit code, or the stream ends in a kill frame (frames.py, version
    4), since a run the wrapper killed sends no member. This reads a stream held whole; _execute reads a framed
    call's frames as its capture gets them (FramedCapture) and links its members only once the tool exited 0.
    The list is never empty: a header declares at least one member and the reader refuses a stream in which a declared
    member never arrived (`count`). A member arrives with no bytes only when the profile marks it may_be_empty and the
    wrapper measured nothing read from stdout and exit 0 (frames.py, version 2).
    """
    items = list(frames.read(io.BytesIO(proc.stdout), container.member_caps(prof.output_manifest or {}, keep), prof.may_be_empty))
    end = items[-1]
    if not isinstance(end, frames.End) or end.status != proc.returncode or end.kill:
        raise _status_error(end if isinstance(end, frames.End) else None, proc.returncode)
    return [item for item in items if isinstance(item, frames.Member)]


def store_members(engagement: str, members: list[frames.Member]) -> list[dict[str, Any]]:
    """Seal each verified member to the engagement's key as evidence, streamed into the store as a whole output is
    (store_evidence); returns the record's `members` list, in stream order. The caller has verified every member
    before this stores the first. An empty member's entry says `empty`: "clean", or "spoke" when its tool wrote to
    stderr, so a run that found nothing is told from one whose tool complained."""
    listed: list[dict[str, Any]] = []
    for member in members:
        stored = store_evidence(engagement, member.data)
        if stored != member.sha256:
            # The store hashes the same bytes the reader verified, so a difference is Knight's own fault.
            raise RuntimeError(f"member {member.name} was stored under {stored}, not the {member.sha256} its frame verified")
        entry: dict[str, Any] = {"name": member.name, "sha256": stored, "bytes": len(member.data)}
        if member.empty:
            entry["empty"] = member.empty
        listed.append(entry)
    return listed


def _status_error(end: frames.End | None, code: int) -> frames.FrameError:
    if end is not None and end.kill:
        return frames.FrameError("status", f"the kill frame says the in-image wrapper killed the tool ({end.kill}) and the process exited with {code}")
    claimed = end.status if end is not None else None
    return frames.FrameError("status", f"the final frame says the tool exited with {claimed}, the process exited with {code}")


def _exit_reason(
    code: int, capture: FramedCapture | None, cut_caps: dict[str, int], cut_by: str | None, declared: dict[str, int], *, oom: bool = False,
) -> tuple[str, str]:
    """Why a call whose tool exited non-zero, or whose container Docker recorded a memory kill in, failed, and the failure the record gives it.

    `oom` is Docker's record (container.MemoryRecord) read true: a 137 then reads as the memory limit's kill with the
    record named, and any other exit, 0 included, keeps the exit's truth beside the record. Either is the tool's exit,
    as today's 137 is, so reports and retries treat them alike. With no such record, a framed call's stream that
    verified to an end whose status is the exit names the kill the wrapper sent, if any (WRAPPER_KILLS); a 137 with no
    kill is a kill the wrapper did not send. An unwrapped call has no frame to ask.
    """
    if oom:
        if code == 137:
            return "tool exited with 137: killed by its memory limit (Docker recorded it)", "tool_exit"
        return f"the tool exited {code}; the daemon recorded an out-of-memory kill in its container", "tool_exit"
    hint, failed = _exit_hint(code, capture, cut_caps, cut_by, declared)
    return f"tool exited with {code}{hint}", failed


def _exit_hint(code: int, capture: FramedCapture | None, cut_caps: dict[str, int], cut_by: str | None, declared: dict[str, int]) -> tuple[str, str]:
    """What a non-zero exit's reason adds after the code, and the failure the record gives it.

    A framed call's stream that verified to an end whose status is the exit names the kill the wrapper sent, if any
    (WRAPPER_KILLS); a 137 with no kill is a kill the wrapper did not send. An unwrapped call has no frame to ask.
    """
    failed = "docker" if code in DOCKER_EXITS else "tool_exit"
    end = capture.end if capture is not None and capture.error is None and capture.fault is None else None
    if end is not None and end.status == code and end.kill:
        said, failed = WRAPPER_KILLS[end.kill]
        if end.kill == "oversize":
            cap = "a member's cap"
            if len(cut_caps) == 1:
                ((name, size),) = cut_caps.items()
                cap = f"its {size} byte member cap" + (f", which {cut_by} cut from the profile's {declared[name]}" if cut_by is not None else "")
            said = said.format(cap=cap)
        return f" ({said})", failed
    if code != 137:
        return "", failed
    if capture is None:
        # 137 is SIGKILL: a tool over its memory limit, or one Knight killed for too much output.
        return " (killed: usually its memory limit, or output over the cap)", failed
    if end is not None and end.status == code:
        return " (killed by a signal the in-image wrapper did not send: usually its memory limit)", failed
    return " (killed with no final frame from the in-image wrapper: usually its memory limit)", failed


class FramedCapture:
    """What a framed call's capture hands its stdout to (daemons.bounded `consume`): it reads the frames as they arrive,
    in reads of at most one chunk, and seals each verified member under a temporary name (records.stage_stream).

    Nothing it seals has its keyed name until `link`, which _execute calls only once the call has returned, is not
    halted, exited 0 and the final frame's status matched that exit, so the exit is classed first, as read_members and
    store_members class it. A violation the reader finds is kept in `error`, and anything else that fails while it
    reads, Knight's own, in `fault`, so the call's exit is still classed before either is used; either stops the
    reading, and the capture reads and drops the rest. `discard` removes every temporary file not linked, and a member
    sealed after it, which a reader left running by a timeout could seal, is removed at once.

    The reader still holds one member's body whole while it verifies its hash (frames.read), and the first member's
    body is kept for the parser; the stream around them is never held.
    """

    def __init__(self, engagement: str, manifest: dict[str, int], may_be_empty: frozenset[str]) -> None:
        self.engagement, self.manifest, self.may_be_empty = engagement, manifest, may_be_empty
        self.handed: daemons.Handed | None = None
        self.end: frames.End | None = None
        self.error: frames.FrameError | None = None
        self.fault: Exception | None = None
        # The first member's body, which a profile with a parser declares as its one member.
        self.first: bytes | None = None
        self._staged: list[tuple[dict[str, Any], records.Staged]] = []
        self._lock = threading.Lock()
        self._closed = False

    @property
    def seen(self) -> int:
        """Every byte of stdout the capture read, handed on or dropped past the cap."""
        return self.handed.seen if self.handed is not None else 0

    def __call__(self, stream: daemons.Handed) -> None:
        self.handed = stream
        try:
            for item in frames.read(stream, self.manifest, self.may_be_empty):
                if isinstance(item, frames.End):
                    self.end = item
                elif not self._stage(item):
                    return
        except frames.FrameError as exc:
            self.error = exc
        except Exception as exc:  # noqa: BLE001 - held until _execute has classed the call's exit, then raised
            self.fault = exc

    def _stage(self, member: frames.Member) -> bool:
        data = member.data
        staged = records.stage_stream(self.engagement, (data[at:at + evidence.CHUNK] for at in range(0, len(data), evidence.CHUNK)))
        entry: dict[str, Any] = {"name": member.name, "sha256": staged.digest, "bytes": len(data)}
        if member.empty:
            entry["empty"] = member.empty
        with self._lock:
            closed = self._closed
            if not closed:
                self._staged.append((entry, staged))
        if closed:
            records.discard_staged(staged)
            return False
        if staged.digest != member.sha256:
            # The store hashes the same bytes the reader verified, so a difference is Knight's own fault.
            raise RuntimeError(f"member {member.name} was stored under {staged.digest}, not the {member.sha256} its frame verified")
        if self.first is None:
            self.first = data
        return True

    def link(self) -> list[dict[str, Any]]:
        """Give each staged member its keyed name, in stream order; returns the record's `members` list, as
        store_members does. The caller has checked the exit and the final frame first."""
        with self._lock:
            held = list(self._staged)
        for _, staged in held:
            records.link_staged(staged)
        return [entry for entry, _ in held]

    def discard(self) -> None:
        """Remove every temporary file this capture sealed and did not link; any member sealed after this is removed."""
        with self._lock:
            self._closed = True
            held = list(self._staged)
        for _, staged in held:
            records.discard_staged(staged)


# The longest run record file name write_record makes.
RECORD_NAME_MAX = 200


def record_name(stamp: str, tool: Any, status: str) -> str:
    """The run record's file name: the tool part made a plain file name and cut so the whole name fits RECORD_NAME_MAX.

    A refused call can name a tool the profile loader refuses, such as one
    with a space or a slash, and its refusal must still be recorded. The
    record body and the chain entry keep the tool as the call named it.
    """
    suffix = f"-{status}.json"
    room = RECORD_NAME_MAX - len(stamp) - 1 - len(suffix)
    return f"{stamp}-{re.sub(r'[^A-Za-z0-9_.-]', '_', str(tool))[:room]}{suffix}"


def write_record(result: Result, extra: dict[str, Any], may_run: list[str] | None = None) -> Path:
    """Write the call's run record through records.py, then its `call` entry in the audit chain, with the hash of the bytes written.

    A chain that refuses the entry (its tail does not verify) raises AuditError naming the record, which stays on
    disk with its evidence. When the call is `unstopped`, the refusal also names the containers in `may_run` and the
    daemon they may still run on, and the `knight halt` command that reaches them: Knight halts nothing by itself,
    and the call's open start still leads the next halt to that daemon.

    An `unstopped` call on knight-net's daemon marks that daemon spent in its stamp first (mark_net_spent), so no later
    call runs there until it is recreated; a mark that cannot be written adds its reason to the call's. Either way the
    call's `standing` says on the terminal what may still stand there and that the daemon takes no further call.
    """
    daemon = extra.get("daemon")
    unmarked = None
    if extra.get("unstopped") and isinstance(daemon, dict) and isinstance(daemon.get("name"), str) and isinstance(daemon.get("host"), str) \
            and daemons.Daemon(daemon["name"], daemon["host"]).on_knight_net:
        unmarked = mark_net_spent(str(daemon.get("id")), result.call["engagement"], SPENT_UNSTOPPED.format(engagement=result.call["engagement"]))
        if unmarked:
            result.reasons = [*result.reasons, unmarked]
        # The record's cleanup text is printed just above these lines by the terminal's own cleanup lines
        # (cli._cleanup_lines, from Result.cleanup), as for a call on any daemon, so the standing lines leave it out.
        # A call that is never recorded prints it through unrecorded, which gives every line net_left_standing gives.
        result.standing = net_left_standing(daemon, None)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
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
        # Only a replay adds its replies, likewise.
        **({"responses": result.responses} if result.responses is not None else {}),
        # Only a garak run adds its probes, likewise.
        **({"probes": result.probes} if result.probes is not None else {}),
        # Only an agent-scan inspect adds its inventory, likewise.
        **({"inventory": result.inventory} if result.inventory is not None else {}),
        # Only a failure whose full text quotes the tool's output keeps that text, here and never in the chain.
        **({"detail": result.detail} if result.detail else {}),
        # The daemon the call asked before its claim, or None for a call refused before that.
        "daemon": None,
        # The chain entry of the call's commit, written once its guard is up and before its tool, or None for a call refused before that.
        "start_entry": None,
        # The address the call's guard gave the tool, and the profile's ATT&CK ids, or None for a call refused before
        # each is known; the call's chain entry holds the same two keys (_record_call). The address is None too for a
        # committed call whose guard's address could not be read, and its call_started entry's `source.reason` says why.
        "source_address": None,
        "attack_ids": None,
        **extra,
    }
    path, record_sha256 = records.write_run_record(result.call["engagement"], result.call["run_id"], record_name(stamp, result.call["tool"], result.status), (json.dumps(body, indent=2, sort_keys=True) + "\n").encode())
    result.cleanup = extra.get("cleanup") or None
    try:
        _record_call(result, extra, path, record_sha256)
    except audit.AuditError as exc:
        raise audit.AuditError(unrecorded(result.call["engagement"], extra, path, exc, may_run, unmarked=unmarked is not None,
                                          reasons=result.reasons)) from exc
    return path


# Why a call is refused when the audit chain records its approval's nonce as spent: one wording, the commit's.
already_spent = commit.already_spent


def pause_refusal(engagement: str, run_id: str, public_key: Path | None) -> tuple[str, bool, str] | None:
    """Why a call of `run_id` is refused because a pause outlived the process that wrote it, or None when nothing holds it.

    The second value is True when the refusal only follows a pause, and False when the verified chain could not be
    read; the third is the refusal's class, `policy` unless the chain's lock stayed held (`infra_transient`). Both lanes ask this before anything else reads the chain: run.execute and osint.execute. Without the
    operator's key no acknowledgement counts, so a paused run id stays refused (audit.paused).
    """
    return pause_check(engagement, run_id, public_key)[0]


def pause_check(engagement: str, run_id: str, public_key: Path | None) -> tuple[tuple[str, bool, str] | None, int]:
    """pause_refusal's answer, and the call's stop generation: the `halt` entries in the chain it read (commit.halts).

    run.execute hands the count to its commit, which refuses when a halt landed after it, lifted or not. The count is
    0 when the chain could not be read, and then the call is refused anyway.
    """
    try:
        chain = audit.entries(engagement)
        pause = audit.paused(chain, run_id, public_key)
    except (audit.AuditError, UnicodeDecodeError) as exc:
        return (f"the audit chain does not verify, so whether run {run_id} is paused cannot be checked: {exc}", False, failure.of_error(exc, failure.POLICY)), 0
    if pause is None:
        return None, commit.halts(chain)
    return (
        f"run {run_id} is paused: audit chain entry {pause['seq']} ({pause['kind']}) stopped it and no operator has "
        f"acknowledged it; read the reasons with knight audit attempts {engagement}, then run "
        f"knight audit acknowledge {engagement} --run-id {run_id} --scope <scope file> --key <operator private key> "
        f"--pub <operator public key>, or start a new run",
        True,
        failure.POLICY,
    ), commit.halts(chain)


def unrecorded(engagement: str, extra: dict[str, Any], record: Path, exc: audit.AuditError, may_run: list[str] | None,
               unmarked: bool = False, reasons: list[str] | None = None) -> str:
    """Why a call's `call` entry was not written, what stands on disk, and, for a call that may still run, how to stop it.

    `unmarked` is True when the call's knight-net daemon could not be marked spent (mark_net_spent). `reasons` are the
    call's own: a refusal because knight-net's rows failed gives them, the mark's failure among them when it had one,
    and names the daemon and the recreate, since its `call` entry was the means that refuses the next call when the
    mark is unwritten."""
    said = f"the audit chain took no entry for this call: {exc}; its run record {record} and its evidence stand"
    daemon = extra.get("daemon") if isinstance(extra.get("daemon"), dict) else {}
    if reasons and isinstance(reasons[0], str) and reasons[0].startswith(NET_ROWS_FAILED) and _ran_on_knight_net(daemon):
        return (f"{said}. It was refused: {'; '.join(reasons)}. Without this entry only the daemon's spent mark, when it "
                f"was written, refuses its next call; before any further call on knight-net's daemon {daemon.get('id')}, "
                f"{NET_RECREATE}")
    if not extra.get("unstopped"):
        return said
    where = f"the Docker daemon {daemon.get('name')} at {daemon.get('host')}" if daemon else "its Docker daemon"
    names = f" ({' or '.join(may_run)})" if may_run else ""
    halt = (
        f"{said}. A container of this call may still run on {where}{names}, and Knight halts nothing by itself; "
        f"to stop it, run: knight halt {shlex.quote(engagement)} --reason 'a call may still run'"
    )
    if not _ran_on_knight_net(daemon):
        return halt
    # On knight-net's daemon the call's start refuses the daemon's next call (net_chain_refusal), and this error is all
    # the terminal prints of the call, so it gives each line net_left_standing gives a call recorded: the record's
    # cleanup text, the daemon, and that a guard or container may still stand and the daemon takes no further call.
    lines = net_left_standing(daemon, extra.get("cleanup"))
    if unmarked and type(extra.get("start_entry")) is not int:
        # A call that wrote no start, as one whose name lookup raised UnstoppedError before its commit, leaves the
        # chain nothing to refuse by, so with its mark unwritten nothing refuses this engagement's next call there.
        lines[-1] = (f"warning: a guard or container of this call may still stand on knight-net's daemon {daemon.get('id')}, "
                     "and Knight could not record that this daemon is spent, so nothing refuses the next call of this "
                     f"engagement on it; before any further call, {NET_RECREATE}")
    return f"{halt}. {'. '.join(lines)}"


def one_outcome(start: int) -> Callable[[list[dict[str, Any]]], str | None]:
    """The check for a call's outcome: it refuses a second `call` entry that names the start at entry `start`.

    Run under the chain's write lock over the verified chain, so one commit takes one outcome however many
    writers race to record it.
    """

    def check(entries: list[dict[str, Any]]) -> str | None:
        for entry in entries:
            data = entry.get("data")
            if entry.get("kind") == "call" and isinstance(data, dict) and type(data.get("start_entry")) is int and data["start_entry"] == start:
                return f"the call started at entry {start} already has its outcome at entry {entry['seq']}"
        return None

    return check


def _record_call(result: Result, extra: dict[str, Any], path: Path, record_sha256: str) -> None:
    start = extra.get("start_entry")
    audit.append(
        result.call["engagement"],
        "call",
        {
            "call_id": extra.get("call_id"),
            "status": result.status,
            "run_id": result.call["run_id"],
            "lane": result.call["lane"],
            "tool": result.call["tool"],
            "profile": result.call.get("profile"),
            "target": result.call["target"],
            "resolved_address": result.call.get("resolved_address"),
            "source_address": extra.get("source_address"),
            "args_sha256": result.call.get("args_sha256"),
            "reasons": result.reasons,
            "evidence_sha256": result.evidence_sha256,
            "record": path.name,
            "record_sha256": record_sha256,
            "rootful_override": extra.get("rootful_override", False),
            # Only a call on knight-net carries the basis it ran on, so every other call's entry keeps its shape.
            **({"isolation_basis": extra["isolation_basis"]} if extra.get("isolation_basis") else {}),
            "plan": extra.get("plan"),
            "claim_refused": extra.get("claim_refused", False),
            # A refusal at a flagged decoy stops its lane; refusals that only follow a stopped lane are marked too.
            "decoy": result.stop_lane,
            "lane_stopped": extra.get("lane_stopped", False),
            "run_stopped": extra.get("run_stopped", False),
            "approval_basis": extra.get("approval_basis"),
            "daemon": extra.get("daemon"),
            "start_entry": extra.get("start_entry"),
            "attack_ids": extra.get("attack_ids"),
            # Only a call to a profile that names ATLAS ids carries them, so every other entry keeps its shape.
            **({"atlas_ids": extra["atlas_ids"]} if extra.get("atlas_ids") else {}),
            # Only a call whose name Knight would not look up carries it, so every other entry keeps its shape.
            **({"lookup_refused": True} if extra.get("lookup_refused") else {}),
            # Only a decoy refusal the gate gave no answer about carries why its decision is absent (gate.Decision.no_answer).
            **({"gate_no_answer": extra["gate_no_answer"]} if extra.get("gate_no_answer") else {}),
            # Only a replay carries the finding it resends and the hash of the request built for it (findings.request).
            **({"replay_of": result.call["replay_of"]} if result.call.get("replay_of") else {}),
            # Only a call whose kill or guard removal its daemon did not confirm: its start stays open (audit.open_starts).
            **({"unstopped": True} if extra.get("unstopped") else {}),
            # Only a finished tool whose guard removal was not confirmed: why, beside its kept output.
            **({"cleanup": extra["cleanup"]} if extra.get("cleanup") else {}),
            # Only a call refused as untested in a family it has no path or profile for carries it (ipv6_path_refusal).
            **({"family_untested": True} if extra.get("family_untested") else {}),
            # Only a call the run's own stop killed carries its cause (proof_stale), so every other entry keeps its shape.
            **({"cause": extra["cause"]} if extra.get("cause") else {}),
            # Only a call that did not run or did not finish carries it, so every `done` entry keeps its shape.
            **({"failure_class": result.failure_class} if result.failure_class else {}),
            # Only a failure with a code of its own carries it beside the fixed reason; a code in DETAIL_CODES also says
            # the full text stays in the sealed run record.
            **({"reason_code": result.reason_code} if result.reason_code else {}),
        },
        # A call that committed takes one outcome: a second `call` entry naming its start is refused. No call is
        # recorded once the chain holds engagement_closed, so a call that outlived close cannot extend a closed chain.
        check=audit.not_closed(result.call["engagement"], one_outcome(start) if type(start) is int else None),
    )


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


def counted(n: int, one: str, many: str) -> str:
    """`n` and the noun for it: "1 address", "2 addresses"."""
    return f"{n} {one if n == 1 else many}"


def replayed_otherwise(records: list[dict[str, Any]], expected: str | None) -> list[int]:
    """The sends whose request hash differs from the hash of the request the harness built, in order; empty when none differs.

    A send that wrote no whole request carries no hash and is not compared, and nothing is compared while the
    harness has built no request of its own (expected is None).
    """
    if expected is None:
        return []
    return [int(r["send"]) for r in records if r.get("request_sha256") is not None and r["request_sha256"] != expected]


def replays(prof: profile.Profile) -> bool:
    """Whether the profile has a finding input, so a call to it reads the finding from the engagement's sealed evidence."""
    return any(spec["type"] == "finding" for spec in prof.data["inputs"].values())


def replay_reader(calls: list[dict[str, Any]], engagement: str) -> records.Reader | None:
    """The engagement's reader, unlocked now, when any of `calls` replays a finding; None when none does.

    The run loop never asks for a passphrase (decision 0022), so the command that runs replay calls unwraps the root
    here, once, before its first call, and hands the reader to every call. A call whose profile does not load is left
    to execute, which refuses it. records.RecordError says why the key is unavailable.
    """
    for call in calls:
        try:
            prof = profile.load(call["lane"], call["tool"], catalog_profile=call.get("profile") or None)
        except (KeyError, TypeError, profile.ProfileError):
            continue
        if replays(prof):
            return records.open(engagement).unlock()
    return None


def replay_request(call: dict[str, Any], prof: profile.Profile, values: dict[str, Any], port: int | None,
                   reader: records.Reader | None = None) -> tuple[dict[str, str], dict[str, Any]] | None:
    """The replay slots and the call's `replay_of` for a profile with a finding input; None for every other profile.

    The request comes from the finding the engagement's audit chain vouches
    for (findings.request), read through `reader`, so its method and path fill
    the slots before the argument hash is taken and the hash binds them. The
    address the gate will approve is not known yet, so only a finding on the
    call's own target is replayed here; findings.FindingError says why a
    finding is not.
    """
    names = [k for k, spec in prof.data["inputs"].items() if spec["type"] == "finding"]
    if not names:
        return None
    # profile.validate holds a profile with a finding input to a scheme input and one port.
    if port is None or not isinstance(values.get("scheme"), str):
        raise profile.ProfileError("a profile with a finding input must name a scheme and one port")
    # The finding must be of the call's own lane, so a replay call never builds a request from another lane's finding.
    req = findings.request(call["engagement"], values[names[0]], call["target"], None, values["scheme"], port, reader=reader, lane=call["lane"])
    _, sha256 = findings.request_bytes(req["method"], req["path"], req["host_header"])
    slots = {"replay.host_header": req["host_header"], "replay.method": req["method"], "replay.path": req["path"]}
    return slots, {"finding": values[names[0]], "tool": req["source"]["tool"], "profile": req["source"]["profile"], "request_sha256": sha256}


def network_for(target: str, box: container.Backend) -> str:
    """Lab names and lab addresses use the internal lab network; everything else the egress bridge.

    A lab address is one inside the lab network's subnets on the call's own backend, the daemon its containers run on.
    The daemons.DaemonError of a daemon that cannot name them is let through, and execute refuses before the claim.
    """
    name = gate_canonical(target)
    if name.endswith(".lab.test"):
        return lab.NETWORK
    if gate.is_ip_literal(name) and any(ipaddress.ip_address(name) in net for net in box.lab_subnets()):
        return lab.NETWORK
    return guard.EGRESS_NETWORK


def gate_canonical(t: str) -> str:
    return t.lower().rstrip(".")


def rootless_refusal(prof: profile.Profile, ident: dict[str, Any], allow_rootful: bool, basis: str | None = None) -> tuple[str | None, bool]:
    """Why this profile may not run on the daemon `ident` describes, or None, and whether the operator's override let it run.

    Decision 0007: only exploit and capture class work needs a rootless runtime, so recon, scan, analyze and verify
    work runs on a rootful daemon, Docker Desktop's included, and never counts as overridden. `ident` is what
    Backend.identity read from the daemon the call's containers run on, so the answer is never the shell's daemon's.

    `basis` is the call's isolation basis (isolation_basis). confined_vm_runc on knight-net's daemon stands in for a
    rootless runtime (decision 0020, as amended): root in knight-net's VM is root in a VM whose rows passed inside this
    call, so the work runs with no override and none is recorded. A basis on any other daemon, and ci_stand_in
    anywhere, changes nothing.
    """
    if basis == CONFINED_VM_RUNC and daemons.Daemon(ident["name"], ident["host"]).on_knight_net:
        return None, False
    if prof.tool_class not in GATED_CLASSES or ident.get("rootless") is True:
        return None, False
    if allow_rootful:
        return None, True
    return f"{prof.tool_class} class work needs a rootless runtime: the Docker daemon {ident['name']} at {ident['host']} is rootful", False


# What a call on knight-net ran on (its record's and its call entry's isolation_basis), and how a call there is refused.
# confined_vm_runc: on macOS, every knight-net row of confine.net_problems passed inside this call. ci_stand_in: off
# macOS, where there is no knight-net, beside the CI runner's root owned marker alone (ci.marker_path), so CI runs the
# same pipeline on its own daemon and the record says so. On macOS a marker never makes a stand-in.
CONFINED_VM_RUNC = "confined_vm_runc"
CI_STAND_IN = "ci_stand_in"
NET_ROWS_FAILED = "knight-net's confinement rows failed inside this call, so no call runs on it (decision 0020, as amended)"
NET_DESKTOP = "Docker Desktop's daemon never runs knight-net's work (decision 0020, as amended)"
NET_OFF_MACOS = "knight-net runs only on macOS in this version; this host has no knight-net"
NET_OFF_LAB = "knight-net has no route off the lab before M3b pull request 13"


def on_macos() -> bool:
    """Whether this host is macOS, the one platform knight-net runs on in this version."""
    return sys.platform == "darwin"


def isolation_basis() -> tuple[str | None, str | None]:
    """The isolation basis of a call on knight-net's daemon, asked inside the call, and None; or None and why it is refused.

    On macOS, confined_vm_runc when confine.net_problems names no problem, and a refusal naming each one otherwise; a
    reader that raises refuses too, so a row that cannot be read never passes. Off macOS, ci_stand_in beside the CI
    runner's marker that anchor.root_owned_problem passes, and NET_OFF_MACOS otherwise, the rows never read.
    """
    if on_macos():
        try:
            problems = confine.net_problems()
        except Exception as exc:  # noqa: BLE001 - fail closed: a row that cannot be read is a row that failed
            problems = [f"{type(exc).__name__}: {exc}"]
        if not problems:
            return CONFINED_VM_RUNC, None
        named = [parse.clean(p) or "a row with no words" for p in problems]
        return None, f"{NET_ROWS_FAILED}: {'; '.join(named)}"
    # Imported here: ci imports this module (as supply.py does).
    from knight import ci

    try:
        problem = anchor.root_owned_problem(ci.marker_path())
    except OSError:
        problem = "no marker"
    if problem is None:
        return CI_STAND_IN, None
    return None, NET_OFF_MACOS


# One knight-net daemon serves one engagement, and none after an unstopped call or a failed row (decision 0020, as
# amended: knight-net is recreated per engagement, and on any doctor failure or unstopped mark). The run loop keeps one
# stamp per daemon id under the Knight home's knight-net folder, owner-only: the engagement the daemon served and, once
# it is spent, why. A recreate gives a new daemon id and so a new stamp. The guest can report any id it likes, so the
# stamp catches the operator's mistakes; the profile on the Mac carries the boundary.
NET_STAMPS = "knight-net"
NET_STAMP_KEYS = frozenset({"daemon_id", "engagement", "spent"})
# The most bytes of a stamp the run loop reads: 64 KiB (kibibytes). A stamp is under 300 bytes.
NET_STAMP_MAX = 64 * 1024
# How a stamp is opened: never through a link, never waiting on a first-in, first-out pipe, never taking a terminal.
NET_STAMP_OPEN = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC
NET_RECREATE = "recreate it with vm/knight-net.sh delete, create, build and start"
SPENT_UNSTOPPED = "a call of engagement {engagement} may still run on it"
SPENT_ROWS = "its confinement rows failed inside a call of engagement {engagement}"


class NetStampError(Exception):
    """A knight-net stamp that is there and cannot be read or written; its text is the call's refusal."""


def net_stamp_path(daemon_id: str) -> Path:
    """Where the stamp of knight-net's daemon `daemon_id` lives. An id holds letters, digits, hyphens and colons alone
    (container.DAEMON_ID), so a colon written as an underscore names one file for each id."""
    return paths.home() / NET_STAMPS / f"daemon-{daemon_id.replace(':', '_')}.json"


def read_net_stamp(daemon_id: str) -> dict[str, Any] | None:
    """The stamp of knight-net's daemon `daemon_id`, or None when it has none.

    Fail closed: a stamp that is there and is not a regular file of this user that no one else may read or write, is
    over NET_STAMP_MAX bytes, is not JSON, or does not hold exactly a stamp's keys for this id raises NetStampError.
    """
    where = f"for daemon {daemon_id}"
    try:
        if not container.DAEMON_ID.fullmatch(daemon_id):
            raise ValueError("the daemon id is not one Docker gives")
        path = net_stamp_path(daemon_id)
        where = f"{path} for daemon {daemon_id}"
        try:
            fd = os.open(path, NET_STAMP_OPEN)
        except FileNotFoundError:
            return None
        try:
            found = os.fstat(fd)
            if not stat.S_ISREG(found.st_mode):
                raise ValueError("it is not a regular file")
            if found.st_uid != os.geteuid() or stat.S_IMODE(found.st_mode) & 0o077:
                raise ValueError(f"it is not owner-only and owned by user {os.geteuid()}")
            raw = os.read(fd, NET_STAMP_MAX + 1)
        finally:
            os.close(fd)
        if len(raw) > NET_STAMP_MAX:
            raise ValueError(f"it is over {NET_STAMP_MAX} bytes")
        doc = json.loads(raw)
        if not (isinstance(doc, dict) and set(doc) == NET_STAMP_KEYS and doc["daemon_id"] == daemon_id
                and isinstance(doc["engagement"], str) and paths.safe_id(doc["engagement"])
                and (doc["spent"] is None or (isinstance(doc["spent"], str) and doc["spent"]))):
            raise ValueError(f"it does not hold {', '.join(sorted(NET_STAMP_KEYS))} for this daemon, each of its kind")
    except (OSError, ValueError, RecursionError, anchor.AnchorError) as exc:
        raise NetStampError(f"knight-net's stamp {where} cannot be read, so which engagement it served is unknown: {exc}; {NET_RECREATE}") from None
    return doc


def net_stamp_refusal(daemon_id: str, engagement: str) -> str | None:
    """Why a call of `engagement` may not run on knight-net's daemon `daemon_id`, by its stamp, or None.

    A spent daemon refuses every call; a daemon that served another engagement refuses this one; a stamp that cannot
    be read refuses (read_net_stamp). A daemon with no stamp, or one that serves this engagement, refuses nothing.
    """
    try:
        found = read_net_stamp(daemon_id)
    except NetStampError as exc:
        return str(exc)
    if found is None:
        return None
    if found["spent"]:
        return f"knight-net's daemon {daemon_id} is marked for recreate: {found['spent']}; {NET_RECREATE} before its next call"
    if found["engagement"] != engagement:
        return f"knight-net's daemon {daemon_id} served engagement {found['engagement']}; {NET_RECREATE} before engagement {engagement}"
    return None


def _net_stamp_bytes(daemon_id: str, engagement: str, spent: str | None) -> bytes:
    return json.dumps({"daemon_id": daemon_id, "engagement": engagement, "spent": spent}, sort_keys=True).encode("utf-8")


def bind_net_stamp(daemon_id: str, engagement: str) -> tuple[str, str] | None:
    """Bind knight-net's daemon `daemon_id` to `engagement` when its stamp names none yet, and give None, or why the
    call is refused with its class.

    The stamp is created new and never overwritten (paths.write_private), so of two engagements racing to a fresh
    daemon one binds it and the other is refused, policy, by the stamp it then reads. A stamp that cannot be written
    refuses as Knight's own state, infra_fatal.
    """
    try:
        path = net_stamp_path(daemon_id)
        paths.private_dir(path.parent)
        paths.write_private(path, _net_stamp_bytes(daemon_id, engagement, None))
    except FileExistsError:
        stamped = net_stamp_refusal(daemon_id, engagement)
        return (stamped, failure.POLICY) if stamped else None
    except (OSError, anchor.AnchorError) as exc:
        return (f"knight-net's stamp for daemon {daemon_id} cannot be written, so the daemon cannot be bound to engagement "
                f"{engagement}: {exc}; {NET_RECREATE}"), failure.INFRA_FATAL
    return None


def mark_net_spent(daemon_id: str, engagement: str, why: str) -> str | None:
    """Mark knight-net's daemon `daemon_id` spent for `why`, so every later call on it is refused until it is recreated,
    and give None, or why the mark could not be written.

    The stamp keeps the engagement it names and the first reason it was spent for; one that cannot be read is
    replaced by a spent stamp of `engagement`, which refuses at least as much.
    """
    try:
        found = read_net_stamp(daemon_id)
    except NetStampError:
        found = None
    if found is not None and found["spent"]:
        return None
    served = found["engagement"] if found is not None else engagement
    try:
        path = net_stamp_path(daemon_id)
        paths.private_dir(path.parent)
        paths.replace_private(path, _net_stamp_bytes(daemon_id, served, why))
    except (OSError, anchor.AnchorError) as exc:
        return f"knight-net's daemon {daemon_id} could not be marked for recreate: {exc}; {NET_RECREATE} before its next call"
    return None


def net_left_standing(daemon: dict[str, Any], cleanup: Any) -> list[str]:
    """The lines the terminal of knight run prints for a call that ended unstopped on knight-net's daemon `daemon`, its
    `daemon` field: the record's `cleanup` text when it has one, the daemon, and that a guard or container of the call
    may still stand and that this daemon takes no further call until it is recreated. That holds whether or not the
    spent mark was written: the chain's `call` entry refuses the next call on this daemon id (net_chain_refusal). The
    call's status and its exit stay as they are."""
    said = str(daemon.get("id"))
    return [
        *([f"cleanup: {cleanup}"] if cleanup else []),
        f"daemon: {daemon['name']} at {daemon['host']}, daemon id {said}",
        f"warning: a guard or container of this call may still stand on knight-net's daemon {said}, and this daemon takes "
        f"no further call until it is recreated; {NET_RECREATE}",
    ]


def _ran_on_knight_net(daemon: Any) -> bool:
    """Whether a `call` entry's `daemon` field names knight-net's daemon, read as daemons.Daemon(name, host).on_knight_net
    reads it. A field that is not a name and a host, as on every entry written before the field, names no daemon."""
    if not (isinstance(daemon, dict) and isinstance(daemon.get("name"), str) and isinstance(daemon.get("host"), str)):
        return False
    try:
        return daemons.Daemon(daemon["name"], daemon["host"]).on_knight_net
    except (daemons.DaemonError, ValueError):
        # A host Knight could not reach a daemon by: only its name can say it was knight-net's.
        return bool(daemon["name"] == daemons.KNIGHT_NET)


def _spent_by(data: dict[str, Any]) -> tuple[str, str, str] | None:
    """What a `call` entry's data says that marks its daemon spent, as (what it records of a matched daemon, what it
    records of an unmatched one, the spent mark's template), or None. Two calls mark it (decision 0020, as amended): an
    unstopped one, and one refused because the daemon's confinement rows failed, whose first reason says so."""
    if data.get("unstopped") is True:
        return ("a call on it whose container or guard may still stand",
                "a call on knight-net's daemon whose container or guard may still stand", SPENT_UNSTOPPED)
    reasons = data.get("reasons")
    if isinstance(reasons, list) and reasons and isinstance(reasons[0], str) and reasons[0].startswith(NET_ROWS_FAILED):
        return ("that its confinement rows failed inside a call",
                "that knight-net's daemon's confinement rows failed inside a call", SPENT_ROWS)
    return None


def net_chain_refusal(daemon_id: str, engagement: str) -> tuple[str, str, str | None] | None:
    """Why a call of `engagement` may not run on knight-net's daemon `daemon_id`, by the engagement's verified audit
    chain, with the refusal's class and, when an entry names this daemon, the spent mark its stamp should carry; or
    None. It writes nothing.

    The stamp's spent mark can fail to be written, and then the stamp alone lets the next call run on a daemon whose
    container or guard may still stand, or whose confinement rows failed. The chain's `call` entry of that call says
    `unstopped`, or gives the failed rows as its first reason, and names its daemon whether or not the mark was
    written, and a later process reads it as this one does, so the refusal holds until the daemon is recreated and
    reports a new id; a release by knight reconcile does not clear it, and neither do rows that pass again (decision
    0020, as amended). The caller retries the mark (_execute).

    A call whose `call` entry was never written either, as when one full disk refuses the mark and the entry, leaves
    its start: a start on knight-net's daemon that no outcome names and whose lease no live process holds refuses as
    an unstopped call does, with the same mark. A `slot_release` or a halt does not clear it.

    Such a knight-net entry with no daemon id that is a string cannot be matched, so it refuses every knight-net call of
    the engagement, with no mark to retry. Entries that name no knight-net daemon, on the ordinary daemon or written
    before the field, refuse nothing here. Fail closed: a chain that cannot be read and verified refuses, in its own
    class, with no mark to retry.
    """
    try:
        chain = audit.entries(engagement)
    except (audit.AuditError, UnicodeDecodeError) as exc:
        return (f"the audit chain of engagement {engagement} cannot be read and verified, so whether a call may still run "
                f"on knight-net's daemon {daemon_id} cannot be checked, and no call runs on it: {exc}"), failure.of_error(exc, failure.POLICY), None
    refused = _net_entry_refusal(chain, daemon_id, engagement)
    if refused:
        return refused
    # A start on knight-net's daemon that no outcome names, and whose lease no live process holds: its call's outcome,
    # and with it any `unstopped`, was never written, as when one full disk fails the mark, the run record and the call
    # entry together, or the process died after its commit. Its container or guard may still stand, so it marks the
    # daemon spent as an unstopped call does. A call still running holds its lease and refuses nothing. A call that
    # ends between the chain read and the lease probe wrote its outcome before it dropped its lease, so the chain is
    # read once more for the starts whose lease was found free.
    unanswered = {seq: data for seq, data in _unanswered_net_starts(chain).items() if not _lease_held(engagement, data.get("call_id"))}
    if unanswered:
        try:
            unanswered = {seq: data for seq, data in _unanswered_net_starts(audit.entries(engagement)).items() if seq in unanswered}
        except (audit.AuditError, UnicodeDecodeError) as exc:
            return (f"the audit chain of engagement {engagement} cannot be read and verified, so whether a call may still run "
                    f"on knight-net's daemon {daemon_id} cannot be checked, and no call runs on it: {exc}"), failure.of_error(exc, failure.POLICY), None
    return _net_start_refusal(unanswered, daemon_id, engagement)


def net_commit_refusal(chain: list[dict[str, Any]], daemon_id: str, engagement: str) -> tuple[str, str] | None:
    """net_chain_refusal's check once more, on the chain a call's commit verified under the chain's write lock
    (commit_call), with the refusal's class; or None. It writes nothing, so the call refused here leaves the spent
    mark to the next call's check.

    While knight reconcile settles an open start it holds that start's lease, so the check before the claim reads the
    start as a live call's and lets the call through; reconcile then abandons it. Here the `call` entries refuse as
    there, and so does a start on knight-net's daemon that an abandoned `call` entry names and no other outcome does:
    its process is gone, so no lease is asked. A start that no outcome names at all is left to the check before the
    claim, since only the lease probe tells it from a call still running."""
    refused = _net_entry_refusal(chain, daemon_id, engagement)
    if refused is None:
        abandoned = {entry["data"]["start_entry"] for entry in chain
                     if entry.get("kind") == "call" and isinstance(entry.get("data"), dict)
                     and entry["data"].get("status") == reconcile.ABANDONED and type(entry["data"].get("start_entry")) is int}
        starts = {seq: data for seq, data in _unanswered_net_starts(chain).items() if seq in abandoned}
        refused = _net_start_refusal(starts, daemon_id, engagement)
    return (refused[0], refused[1]) if refused else None


def _net_entry_refusal(chain: list[dict[str, Any]], daemon_id: str, engagement: str) -> tuple[str, str, str | None] | None:
    """Why a call may not run on knight-net's daemon `daemon_id` by a `call` entry of `chain` that marks a knight-net
    daemon spent (_spent_by), as net_chain_refusal gives it; or None."""
    for entry in chain:
        data = entry.get("data")
        if entry.get("kind") != "call" or not isinstance(data, dict):
            continue
        spent = _spent_by(data)
        daemon = data.get("daemon")
        if spent is None or not _ran_on_knight_net(daemon):
            continue
        matched, unmatched, mark = spent
        found = daemon.get("id")
        if not isinstance(found, str):
            said = "missing" if "id" not in daemon else "not a string"
            return (f"knight-net's daemon {daemon_id} takes no call of engagement {engagement}: audit chain entry {entry.get('seq')} "
                    f"records {unmatched}, and its daemon id is {said}, so Knight cannot match it against this daemon or "
                    f"vouch for it"), failure.POLICY, None
        if found == daemon_id:
            return (f"knight-net's daemon {daemon_id} takes no further call: audit chain entry {entry.get('seq')} records "
                    f"{matched}; {NET_RECREATE} before its next call"), failure.POLICY, mark.format(engagement=engagement)
    return None


def _net_start_refusal(starts: dict[int, dict[str, Any]], daemon_id: str, engagement: str) -> tuple[str, str, str | None] | None:
    """Why a call may not run on knight-net's daemon `daemon_id` by one of `starts`, knight-net starts whose outcome
    was never written (_unanswered_net_starts), as net_chain_refusal gives it; or None."""
    for seq, data in sorted(starts.items()):
        found = data["daemon"].get("id")
        if not isinstance(found, str):
            said = "missing" if "id" not in data["daemon"] else "not a string"
            return (f"knight-net's daemon {daemon_id} takes no call of engagement {engagement}: audit chain entry {seq} "
                    f"records the start of a call on knight-net's daemon whose outcome was never written, so its container "
                    f"or guard may still stand, and its daemon id is {said}, so Knight cannot match it against this daemon "
                    f"or vouch for it"), failure.POLICY, None
        if found == daemon_id:
            return (f"knight-net's daemon {daemon_id} takes no further call: audit chain entry {seq} records the start of a "
                    f"call on it whose outcome was never written, so its container or guard may still stand; "
                    f"{NET_RECREATE} before its next call"), failure.POLICY, SPENT_UNSTOPPED.format(engagement=engagement)
    return None


def _unanswered_net_starts(chain: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    """The data of each call start in `chain` that names knight-net's daemon and that no `call` or `osint_query` entry
    names as its start, by the start's seq. A `slot_release` or a halt does not answer a start here: neither says what
    the call left standing. Nor does a `call` entry knight reconcile wrote as abandoned: it says only that the outcome
    is unknown, so the call may have left its guard or container on the daemon, and only a recreated daemon (a new id)
    takes the next call."""
    starts: dict[int, dict[str, Any]] = {}
    for entry in chain:
        data = entry.get("data")
        if not isinstance(data, dict):
            continue
        kind = entry.get("kind")
        if kind == audit.CALL_STARTED and type(entry.get("seq")) is int and _ran_on_knight_net(data.get("daemon")):
            starts[entry["seq"]] = data
        elif kind == "call" and data.get("status") == reconcile.ABANDONED:
            continue
        elif kind in ("call", reconcile.OSINT_QUERY) and type(data.get("start_entry")) is int:
            starts.pop(data["start_entry"], None)
    return starts


def _lease_held(engagement: str, call_id: Any) -> bool:
    """Whether a live process holds the lease of call `call_id` of `engagement` (reconcile.lease), asked without
    taking it and without writing. A call id that names no lease, a lease file that is gone, and one that cannot be
    opened all read as free, so the start they belong to refuses (fail closed)."""
    try:
        path = reconcile.lease_path(engagement, call_id) if isinstance(call_id, str) else None
    except reconcile.ReconcileError:
        path = None
    if path is None:
        return False
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    except OSError:
        return False
    finally:
        # Closing the file drops the lock this probe may have taken.
        os.close(fd)
    return False


# The runtime Docker runs each isolation class under: runc's is the one a call that names no runtime gets on a daemon
# that keeps runc its default, and gvisor's is the one container_argv passes. vm has none, since no backend runs it.
CLASS_RUNTIMES = {"runc": "runc", "gvisor": "runsc"}


def runtime_record(ident: dict[str, Any], isolation_class: str) -> dict[str, Any]:
    """What a run record says the call's class runs under, from the daemon reply `ident` (Backend.identity).

    The class, the runtime Docker runs it under (CLASS_RUNTIMES, None for vm), that runtime's entry with its path and
    arguments as the daemon registers it (daemons.runtimes_from_info), None when it registers none, and the Docker
    Engine version the daemon reports. The daemon's own word, read before the run, never proof of what ran.
    """
    name = CLASS_RUNTIMES.get(isolation_class)
    runtimes = ident.get("runtimes")
    entry = runtimes.get(name) if name and isinstance(runtimes, dict) else None
    return {"class": isolation_class, "name": name, "entry": dict(entry) if isinstance(entry, dict) else None, "engine_version": ident.get("version")}


def lookup_refusal(target: str, network: str, ident: dict[str, Any]) -> str | None:
    """Why this call's lab name will not be looked up on the daemon `ident` describes, or None, decided before any claim.

    A lab name is looked up behind a guard open only to Docker's resolver, which holds only on a Docker Engine whose
    internal networks forward nothing from the host's own resolvers (26 or later, the CVE-2024-29018 fix; doctor holds
    the lanes daemon to the same floor). Another engine, such as Podman, runs no resolver at 127.0.0.11, so no upgrade
    of it helps and it is refused in those words. An address needs no lookup, and a name off the lab is looked up by
    the harness over DNS over HTTPS, on no daemon at all.
    """
    if gate.is_ip_literal(target) or network != lab.NETWORK:
        return None
    version = ident.get("version")
    major = daemons.engine_major(version)
    if major is not None and not daemons.is_docker_engine(version):
        return (
            f"the Docker daemon {ident['name']} at {ident['host']} reports server version {version}, which is not Docker Engine's "
            f"(Podman reports its own version there); Knight looks a lab name up only through Docker Engine's embedded resolver at "
            f"{guard.EMBEDDED_RESOLVER}, so give the target's address"
        )
    if major is not None and major >= daemons.MOBY_FLOOR:
        return None
    said = f"Docker Engine {version}" if major is not None else "an engine that reports no Docker Engine version"
    return (
        f"the Docker daemon {ident['name']} at {ident['host']} runs {said}; Knight looks a lab name up only on Docker Engine "
        f"{daemons.MOBY_FLOOR} or later, whose internal networks forward no DNS from the host (CVE-2024-29018); upgrade Docker, or give the target's address"
    )


def call_family(call: dict[str, Any]) -> tuple[int, str | None]:
    """(the address family the call connects over, None), or (4, why the call is refused before the gate asks).

    The gate's reading: `address_family` when the call names one, else 6 for an IPv6 address target in
    its one spelling and 4 for anything else, an IPv4-mapped address and a name included. A family the call names must
    be the number 4 or 6, a bool not counting as one, and an address target must be of it.
    """
    try:
        target = addresses.canonical(gate_canonical(call["target"]))
    except addresses.AddressError:
        # A zone is free text: not an address here, and refused once the gate has judged the call.
        target = ""
    literal = ipaddress.ip_address(target).version if gate.is_ip_literal(target) else None
    if "address_family" not in call:
        return (6 if literal == 6 else 4), None
    value = call["address_family"]
    if type(value) is not int or value not in (4, 6):
        return 4, f"address_family must be 4 or 6, not {value!r}"
    if literal is not None and literal != value:
        return 4, f"target {call['target']!r} is an IPv{literal} address, and the call names address family {value}"
    return value, None


def ipv6_path_refusal(network: str, ident: dict[str, Any], box: container.Backend) -> str | None:
    """Why a family 6 call on `network`, through the daemon `ident` describes on `box`, has no IPv6 path, or None.

    A path needs a daemon other than knight-re, which carries no egress, and a network with an IPv6 subnet: the lab
    network on the lab, knight-egress off it, where this machine must also have an IPv6 default route (read with no
    packet sent, authorize.host_ipv6_route). The judge reads the networks' subnets and the host's route, never an
    address inside a container; the guard's own route check is the per-address one. Every refusal names the part that
    failed, and a read that fails refuses too, so a call never connects for want of an answer.
    """
    if daemons.Daemon(ident["name"], ident["host"]).on_knight_re:
        return f"{NO_IPV6_PATH}: the call's daemon is knight-re, which carries no egress"
    try:
        if network == lab.NETWORK:
            if not any(n.version == 6 for n in box.lab_subnets()):
                return f"{NO_IPV6_PATH}: {lab.NETWORK} on the Docker daemon {ident['name']} carries IPv4 only"
            return None
        if not any(n.version == 6 for n in box.egress_subnets()):
            if box.egress_fallback():
                # The daemon refused IPv6 when the network was made, and a labelled network is never made again, so only
                # the operator can give it IPv6 once the daemon does.
                return (f"{NO_IPV6_PATH}: {guard.EGRESS_NETWORK} on the Docker daemon {ident['name']} carries IPv4 only, with the "
                        f"label {guard.FALLBACK_LABEL[0]} Knight gives it when the daemon refuses IPv6, and Knight never makes a "
                        f"labelled network again; once the daemon gives IPv6, run `docker network rm {guard.EGRESS_NETWORK}` while no "
                        "run uses it, and the next call makes it with both families")
            return f"{NO_IPV6_PATH}: {guard.EGRESS_NETWORK} on the Docker daemon {ident['name']} carries IPv4 only"
        if authorize.host_ipv6_route() is None:
            return f"{NO_IPV6_PATH}: this machine has no IPv6 default route"
    except (daemons.DaemonError, authorize.AuthorizationError) as exc:
        return f"{NO_IPV6_PATH}: {exc}"
    return None


def family_refusal(call: dict[str, Any], prof: profile.Profile, network: str, ident: dict[str, Any], box: container.Backend) -> str | None:
    """Why a family 6 call is recorded untested before the claim, or None: its profile names no family 6 arguments, or
    it has no IPv6 path (ipv6_path_refusal)."""
    if not prof.serves(6):
        named = "/".join(p for p in (call["lane"], call["tool"], call.get("profile")) if p)
        return f"the {named} profile names no family 6 arguments (family_args), so a family 6 call to it is recorded untested"
    return ipv6_path_refusal(network, ident, box)


def literal_refusal(call_target: str, target: str, own: Callable[[], list[authorize.OwnNetwork]] | None = None, scope: dict[str, Any] | None = None) -> str | None:
    """Why an address given as a target off the lab is refused before the claim, or None.

    `target` is the address in its one spelling and `call_target` as the call gave it. Off the lab the tool joins its
    guard's network namespace, so a loopback address there is the guard's own empty loopback. An IPv4 address on the
    never-connect list (a cloud metadata address, link-local, Docker Desktop's host network and the rest of
    addresses.NEVER_V4) is refused here in every mode, before any claim, and the gate refuses it too (decision 0030).
    In both families, an address inside Knight's own networks for the call's daemon, as `own` reads them
    (authorize.own_networks: knight-egress and the lab network's subnets, this machine's addresses, and the prefixes
    it is on unless a target of `scope` lies inside one), is refused as the screen refuses such an answer. `own` may
    raise, and the caller refuses the call on it.
    """
    ip = ipaddress.ip_address(target)
    if ip.is_loopback:
        return f"{call_target!r} names this machine; off the lab the tool's loopback is the guard's own empty namespace, so there is nothing to test"
    kind = addresses.never_kind(ip) if ip.version == 4 else None
    if kind is not None:
        return f"{call_target!r} is {kind}, which no target off the lab can be; Knight does not connect to it"
    if ip.version == 6 and ip.is_unspecified:
        return f"{call_target!r} is the unspecified address, which no target can be"
    if own is None:
        return None
    net = authorize._inside_own(ip, own(), authorize._scope_networks(scope or {}))
    if net is None:
        return None
    tail = "add an IP address or range inside it to the scope's targets to test it" if net.kind == "prefix" else "Knight does not connect to it"
    return f"{call_target!r} is {authorize._where(net)}; {tail}"


def lab_gateway_refusal(
    call_target: str, target: str,
    gateways: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ipaddress.IPv4Address | ipaddress.IPv6Address | None]],
) -> str | None:
    """Why an address given as a target on the lab network is refused before the claim, or None.

    `target` is the address in its one spelling and `call_target` as the call gave it. The gateway of each of the lab
    network's subnets, in either family, is the Docker host's side of the lab bridge, never a lab service, so a scope
    range that covers it opens nothing there. `gateways` (container.Backend.lab_gateways) pairs each subnet with the
    gateway the daemon reports for it. Docker gives an IPv6 network with an ip_range and no named gateway the first
    free address of that range, so only the daemon's report places it; lab/compose.ipv6.yaml names ::1. Where the
    daemon reports none, the subnet's first address after the network's own is taken, as Docker then gives the bridge.
    """
    ip = ipaddress.ip_address(target)
    for net, gateway in gateways:
        if net.version != ip.version:
            continue
        if gateway is None and net.num_addresses > 1:
            gateway = net.network_address + 1
        if ip == gateway:
            return f"{call_target!r} is the gateway of {net}, a subnet of the lab network, which is the Docker host's side of the bridge; Knight does not connect to it"
    return None


def resolver(prof: profile.Profile) -> profile.Profile:
    """The profile whose list scan resolves names for this one: its own, or the scout lane's nmap."""
    return prof if "resolve_argv" in prof.data else profile.load(*binding.RESOLVER)


def resolve(
    prof: profile.Profile,
    target: str,
    network: str,
    run_id: str,
    engagement: str,
    image: str | None = None,
    backend: container.Backend | None = None,
    *,
    lane: str = "",
    guard_image: str | None = None,
    stopped: container.Stopped | None = None,
    name: str | None = None,
    call_id: str | None = None,
    attempt: int | None = None,
    budget: commit.Deadline | None = None,
    deadline: datetime | None = None,
    window_end: datetime | None = None,
    lookup: profile.Profile | None = None,
    family: int = 4,
) -> str:
    """Look a lab hostname up with a list scan, which sends nothing to the target, behind a guard open only to Docker's resolver.

    A profile without its own resolve step resolves with the scout lane's nmap list scan; `lookup` is that profile
    as the caller read it once for the call's exec_sha256 (binding.resolver_read), and without it it is read here. `image` is the
    resolver's image when the caller already built or found it, `backend` the one the call runs on, and
    `guard_image` the guard image it made ready. The lookup's container and its guard carry the call's `lane`, so
    a lane stop kills them, and `stopped` is asked before the guard starts and once it is up, as for the tool.
    `call_id` and `attempt` name the call the lookup belongs to: its container is knight-<call id>-<attempt>-resolve
    unless `name` says otherwise, and both it and its guard carry them as labels. A stop raises RunError with its
    reason, or container.UnstoppedError with `ran` False when the guard may not have been removed. A lookup that finished while its guard's removal was not confirmed raises container.UnstoppedError
    with `ran` True, so the call fails and no tool starts. A lookup that ran and found no address raises NotResolvedError.
    One whose container Docker recorded a memory kill in, or that exited 0 with a record Knight cannot read, raises
    RunError, so no address is taken from it.
    `budget` is the call's budget before its commit (commit.Deadline): the lookup waits for the smaller of its own
    LOOKUP_SECONDS and what is left, its guard's start too, and commit.BudgetSpent is raised once nothing is left.
    With a budget its guard drops all traffic and exits GUARD_GRACE_SECONDS after the latest the lookup can end, never
    past `window_end` (commit.guard_until), and `deadline`, the call's hard deadline, labels both containers. A name off the lab raises RunError
    before any container: execute() looks such a name up over DNS over HTTPS before the claim
    (authorize.Prover.target_address), and no container ever does. A family 6 lookup lists the name with the profile's
    family 6 arguments, and only an IPv6 address inside one of the lab network's IPv6 subnets answers it.
    """
    if gate.is_ip_literal(target):
        return target
    if network != lab.NETWORK:
        # On the egress network Docker's resolver forwards a lookup from the daemon's own namespace, past any guard.
        raise RunError(f"{target!r} is off the lab, and Knight looks names off the lab up only over DNS over HTTPS, never in a container")
    prof = lookup if lookup is not None else resolver(prof)
    name = name or (f"knight-{call_id}-{attempt}-resolve" if call_id is not None else f"knight-resolve-{secrets.token_hex(4)}")
    box = backend or container.backend()
    # execute() passes the image it built or found before any claim, so resolving never starts a build; without
    # one, the backend makes it ready on the daemon the lookup runs on.
    image = image or box.image(prof, engagement)
    timeout, until = LOOKUP_SECONDS, None
    if budget is not None:
        # Whole seconds, at least one: what the budget leaves for the list scan, measured before its guard starts.
        timeout = max(1, int(budget.step(LOOKUP_SECONDS)))
        until = commit.guard_until(budget.ends_at + timedelta(seconds=timeout), window_end)
    isolation = container.Isolation(
        network, run_id, engagement, lane, allowed=guard.EMBEDDED_RESOLVER, guard_image=guard_image, mode=container.RESOLVE, call_id=call_id, attempt=attempt,
        deadline=deadline, until=until,
    )
    outcome = box.run(prof, prof.resolve_argv(target, family=family), image, isolation, name=name, timeout=timeout, stopped=stopped, step=budget.step if budget is not None else None)
    if outcome.stopped and outcome.unstopped:
        raise container.UnstoppedError(outcome.stopped, ran=False)
    if outcome.stopped:
        raise RunError(outcome.stopped)
    if outcome.cleanup:
        # A lookup that finished with its guard possibly still up fails the call: the tool would
        # start beside a guard Knight could not confirm gone.
        raise container.UnstoppedError(outcome.cleanup)
    proc = outcome.proc
    # Docker's record of a memory kill in the lookup's container (container.MemoryRecord), read as a tool's is: a list
    # scan that a memory kill cut short can still exit 0 with part of its output, so no address is taken from a run the
    # record names a kill in, or from one that exited 0 while its record cannot be read. A lookup that exited non-zero
    # finds no address below whatever its record says.
    memory, code = outcome.memory, proc.returncode if proc is not None else None
    if memory is not None and memory.oom_killed:
        raise RunError(f"the name lookup exited {code}; the daemon recorded an out-of-memory kill in its container, so no address is taken from it")
    if code == 0 and (memory is None or memory.oom_killed is None):
        why = memory.why if memory is not None else "the backend gave no record"
        raise RunError(f"cannot read whether the memory limit killed a process in the name lookup's container: {why}")
    found = ADDRESS.findall(proc.stdout.decode("utf-8", "replace"))
    if family == 6 and found:
        found = lab_ipv6(found, box.lab_subnets())
    if proc.returncode != 0 or not found:
        raise NotResolvedError(f"cannot resolve {target!r} on the {network} network")
    return found[0]


def lab_ipv6(found: list[str], subnets: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> list[str]:
    """The addresses of a family 6 lab lookup that are IPv6 addresses inside one of the lab network's IPv6 subnets."""
    sixes = [n for n in subnets if n.version == 6]
    out = []
    for text in found:
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            continue
        if ip.version == 6 and any(ip in n for n in sixes):
            out.append(text)
    return out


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
    run_killed: Callable[[], tuple[str, str] | None] | None = None,
    per_target: int = 1,
    reader: records.Reader | None = None,
    *,
    call_id: str | None = None,
    held: Callable[[], bool] | None = None,
) -> Result:
    """Check and run one call. `lane_stopped`, when given, returns why the call's lane was stopped, or None.

    `run_stopped`, when given, returns why the whole run stopped (paused as likely injection, or its run
    credential revoked or expired), or None. `run_stopped` is asked before the run's claim, and both are asked
    before every DNS over HTTPS request that looks a name off the lab up and once more when that lookup and its
    screen pass, before the claim, and before each guard starts and again once it is up, the lab lookup's and the
    tool's, and once more after the tool's commit, so a call that passed its checks before the stop never starts its
    tool. A stop after the commit leaves the claim and the approval spent, and the call's outcome closes the commit.
    The commit itself refuses a halt file, a halt the chain gained since this call's pause check, lifted or not, an
    ended window and an expired approval (commit.check), and a call whose address already holds `per_target` open
    commits of this engagement, naming them; that refusal is `infra_transient`, so no run credential counts it.
    `prover` holds the run's owner proofs; without one the call checks them afresh, as a new run does.
    `run_killed`, when given, is asked once after the tool returns, unless a halt or a lane stop answers first: a
    cause and a reason when the run's own stop killed its running work (`proof_stale`), so the call is recorded
    halted with that cause, or None.
    `reader` is the engagement's reader its command unlocked (replay_reader), which a replay call reads its finding
    through; a replay call without one is refused `infra_fatal`, since the run never asks for a passphrase. A dry run
    with no reader opens its own.
    `call_id`, when given, is the id this attempt runs under in place of a new one: knightd hands each call the id its
    queue row holds (dispatch.execute_many `call_ids`). It must be 32 lowercase hex digits, else RunError before any
    entry or lease. The call document never names it.
    `held`, when given, is the caller's hold, asked without waiting (knightd's pump through dispatch.execute_many): True
    when the caller has held the batch since it let this call go. It is asked at every check before the commit, after
    the halt and the run and lane stops wherever that check asks them: after the pause check, before the tool set, at
    the check before the claim, at every stop asked before a guard starts and once it is up, as the commit begins,
    before the call's first chain write, and last under the chain's lock once the commit's check has passed, through
    `ask_under_lock`, so a hold that lands while the commit waits for that lock still stops the call. A True answer
    ends the call there, with no record and no chain entry of its own,
    in a Result marked `held_back`, which the dispatcher hands back, unless the tool's guard was up and its removal is
    not confirmed: that call is refused and recorded, class infra_transient. It is never asked once the commit is written: a hold that lands after it lets the tool
    start (LIMITATIONS.md, Known gaps).
    """
    # The id of this attempt at the call, minted before any entry, so its commit, its outcome, its run record and its
    # containers' names and labels all name it, and a call refused before its commit names one too. The call's lease
    # (reconcile.lease) is held from here until the call returns, so knight reconcile leaves the call alone while this
    # process lives and may settle it once the process has died. A dry run, which writes nothing, takes no lease, and
    # neither does a call whose engagement cannot name a folder, which _execute refuses before any entry. Any other call
    # holds the install lock shared for its whole run (supply.call_hold): it waits while knight tools install runs, up
    # to audit.LOCK_SECONDS, then it refuses infra_transient, and no install starts until it returns.
    if call_id is None:
        call_id = secrets.token_hex(16)
    elif not isinstance(call_id, str) or not re.fullmatch(r"[0-9a-f]{32}", call_id):
        raise RunError("call_id must be 32 lowercase hex digits")
    engagement = call.get("engagement") if isinstance(call, dict) else None
    if dry_run or not isinstance(engagement, str) or not paths.safe_id(engagement):
        with contextlib.ExitStack() as kept:
            return _execute(call, verified_scope, public_key, approval_doc=approval_doc, ledger_path=ledger_path, allow_rootful=allow_rootful, dry_run=dry_run, lane_stopped=lane_stopped, batch_doc=batch_doc, prover=prover, run_stopped=run_stopped, run_killed=run_killed, per_target=per_target, reader=reader, call_id=call_id, held=held, kept=kept)
    with contextlib.ExitStack() as kept:
        try:
            kept.enter_context(supply.call_hold())
        except supply.HoldError as exc:
            # An install lock Knight cannot open (a link planted in its place, ELOOP) is Knight's own state: nothing
            # ran, nothing was written, and no run credential counts it.
            return Result("refused", call, reasons=[str(exc)], failure_class=failure.INFRA_FATAL)
        except audit.LockTimeout as exc:
            # knight tools install held the install lock past the bound (supply.call_hold, audit.LOCK_SECONDS):
            # Knight's own scheduling, nothing ran, so the refusal is infra_transient and no run credential counts it
            # (findings-C row 16).
            return Result("refused", call, reasons=[str(exc)], failure_class=failure.INFRA_TRANSIENT)
        kept.enter_context(reconcile.lease(engagement, call_id))
        return _execute(call, verified_scope, public_key, approval_doc=approval_doc, ledger_path=ledger_path, allow_rootful=allow_rootful, dry_run=dry_run, lane_stopped=lane_stopped, batch_doc=batch_doc, prover=prover, run_stopped=run_stopped, run_killed=run_killed, per_target=per_target, reader=reader, call_id=call_id, held=held, kept=kept)


def _refuse_a_call_too_deep_to_record(call: dict[str, Any]) -> None:
    """The call is sealed inside its record, and the reader refuses a record nested past records.MAX_JSON_DEPTH, so a
    call deep enough to make its own record unreadable is refused before the gate or any tool sees it. Half the cap
    leaves room for the record around it; a real call is a few levels deep. (A helper, since _execute names its parsed
    output `records`.)"""
    try:
        records.check_depth(json.dumps(call), records.MAX_JSON_DEPTH // 2)
    except (ValueError, RecursionError) as exc:  # json.dumps itself gives up on a very deep call
        raise RunError(f"call is refused: {exc}") from exc


def ai_slots(endpoint: str | None, target: Any, verified_scope: dict[str, Any]) -> dict[str, str]:
    """The ai lane slots (profile.AI_SLOTS) from the one ai_endpoints entry of the signed scope with id `endpoint` and
    the call's `target`.

    `endpoint` is the id profile.ai_endpoint set on the call, never a caller's, and no input is read, so no text from
    the call reaches these arguments. The entry is picked by id and target, as the gate and profile.ai_endpoint pick it:
    the scope schema does not make ids unique, so an entry with the same id for another target is passed over. No id,
    no entry or several with that id and target, or an entry whose path does not full match AI_PATH within AI_MAX_PATH
    characters or whose shape is not in AI_SHAPES gives {}, and a profile that uses the slots is then refused
    (NO_AI_ENDPOINT).

    The Host header is built as findings.request builds the replay's: findings.host_header of the canonical target and
    the entry's port, under http, the scheme garak/run connects with. An entry whose port is not a whole number from 1
    to 65535, or whose target gives no header AI_HOST_HEADER full matches, gives {} too.
    """
    entries = verified_scope.get("ai_endpoints")
    if not isinstance(endpoint, str) or not isinstance(entries, list) or not isinstance(target, str):
        return {}
    found = [e for e in entries if isinstance(e, dict) and e.get("id") == endpoint and e.get("target") == target]
    if len(found) != 1:
        return {}
    path, shape, port = found[0].get("path"), found[0].get("shape"), found[0].get("port")
    if not (isinstance(path, str) and len(path) <= AI_MAX_PATH and AI_PATH.fullmatch(path)):
        return {}
    if not (isinstance(shape, str) and shape in AI_SHAPES):
        return {}
    if type(port) is not int or not 1 <= port <= 65535:
        return {}
    try:
        header = findings.host_header(records.canonical_target(target), "http", port)
    except records.RecordError:
        return {}
    if not AI_HOST_HEADER.fullmatch(header):
        return {}
    return {"ai.path": path, "ai.shape": shape, "ai.host_header": header}


def mcp_slots(server_id: str | None, target: Any, port: Any, verified_scope: dict[str, Any]) -> dict[str, str]:
    """The mcp lane slots (profile.MCP_SLOTS) from the one mcp_servers entry of the signed scope with id `server_id`
    and the call's `target`, when that entry's port is the call's egress `port`.

    `server_id` is the id profile.mcp_server set on the call from its target and egress_port, never a caller's, and no
    input is read, so no text from the call reaches these arguments. The entry is picked by id and target: the scope
    schema does not make ids unique, so an entry with the same id for another target is passed over. Its port is
    checked here too, so an id naming an entry on another port of the target fills nothing, whoever set it; a port
    matches only as a whole number on both sides. No id, no entry or several with that id and target, an entry on
    another port, or an entry whose path does not full match AI_PATH within AI_MAX_PATH characters or whose scheme is
    not in MCP_SCHEMES gives {}, and a profile that uses the slots is then refused (NO_MCP_SERVER).
    """
    entries = verified_scope.get("mcp_servers")
    if not isinstance(server_id, str) or not isinstance(entries, list):
        return {}
    found = [e for e in entries if isinstance(e, dict) and e.get("id") == server_id and e.get("target") == target]
    if len(found) != 1:
        return {}
    if type(port) is not int or type(found[0].get("port")) is not int or found[0].get("port") != port:
        return {}
    path, scheme = found[0].get("path"), found[0].get("scheme")
    if not (isinstance(path, str) and len(path) <= AI_MAX_PATH and AI_PATH.fullmatch(path)):
        return {}
    if not (isinstance(scheme, str) and scheme in MCP_SCHEMES):
        return {}
    return {"mcp.path": path, "mcp.scheme": scheme}


def _execute(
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
    run_killed: Callable[[], tuple[str, str] | None] | None = None,
    per_target: int = 1,
    reader: records.Reader | None = None,
    *,
    call_id: str,
    held: Callable[[], bool] | None = None,
    kept: contextlib.ExitStack,
) -> Result:
    """execute's body, run under the lease of the call id execute minted. `kept` is execute's stack, which removes a
    framed call's temporary member files on every way out (FramedCapture.discard)."""
    if approval_doc is not None and batch_doc is not None:
        raise RunError("give a call its own approval or a batch approval, not both")
    if type(per_target) is not int or per_target < 1:
        raise RunError(f"per_target {per_target!r} must be a whole number from 1")
    attempt = 1
    # Fields only the harness may set; a caller's value is discarded.
    call = {k: v for k, v in call.items() if k not in ("approval", *HARNESS_ONLY, *gate.EMBEDDED_FIELDS, *EXEC_FIELDS)}
    _refuse_a_call_too_deep_to_record(call)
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
        if not paths.safe_id(call[key]):
            raise RunError(f"call {key} {call[key]!r} must be letters, digits, dot, dash or underscore")
    # The model endpoint an ai lane call reaches is the signed scope's, so the gate, the record and a dry run all see
    # the harness's id and never the caller's.
    endpoint = profile.ai_endpoint(call, signed_scope)
    if endpoint is not None:
        call["ai_endpoint"] = endpoint
    # The family the call connects over, as the gate reads it. A family 4 call keeps no field, so its record, its
    # chain entry and its claim keep the bytes an older Knight gave them.
    family, refused_family = call_family(call)
    if refused_family is None and family == 4:
        call.pop("address_family", None)
    if not dry_run:
        # A call for an engagement its scope does not name is refused here, before any key of that engagement is read
        # or made, for the reason the gate gives it: every call of that engagement fails it, so it is run-wide. Nothing
        # is recorded, since that engagement's chain is not this scope's to write.
        mismatch = keystore.scope_refusal(call["engagement"], verified_scope)
        if mismatch:
            return Result("refused", call, reasons=[mismatch], run_wide=True, failure_class=failure.POLICY)

    def card_refusal() -> Result | None:
        """None once the call holds its engagement's writer card; else the refusal, unrecorded and uncounted.

        Everything the call writes is sealed to its engagement's key, so the card comes before the call's first entry
        or record (keystore.ensure), and under file custody that makes the key. It is asked after the anchor, so a call
        the anchor refuses writes nothing, not even a key. A refusal recorded before the anchor is asked (a grandfathered
        tool, a replay call with no reader, a profile that does not load) asks for the card before its record.
        """
        try:
            keystore.ensure(call["engagement"], scope=signed_scope)
        except audit.LockTimeout as exc:
            return Result("refused", call, reasons=[str(exc)], failure_class=exc.failure_class)
        except keystore.KeystoreError as exc:
            return Result("refused", call, reasons=[str(exc)], failure_class=failure.INFRA_FATAL)
        return None

    def recorded(result: Result) -> Result:
        """`result`, with its run record written when this is no dry run and the call can have its writer card."""
        if dry_run:
            return result
        refused = card_refusal()
        if refused is not None:
            return refused
        result.record = write_record(result, {"plan": ref, "call_id": call_id})
        return result

    if refused_family:
        # Before the first gate ask: a family the harness does not know, or one an address target is not of.
        return recorded(Result("refused", call, reasons=[refused_family], failure_class=failure.POLICY))
    # The gate allows a grandfathered tool, and knight run refuses it even once a profile file exists. The refusal
    # counts against the run like a refused profile: no advisor offers the tool, so a call naming it was written by hand.
    # This is the run's first read of the catalog, so a catalog the gate would read otherwise (tools.CatalogError) or one
    # that cannot be read is refused here, as binding.members refuses it on every other path, with only fixed words in
    # the chain (CATALOG_REFUSED).
    try:
        grandfathered = tools.grandfathered()
    except CATALOG_UNREAD as exc:
        return recorded(catalog_refused(call, exc))
    if call["tool"] in grandfathered:
        return recorded(Result("refused", call, reasons=[f"{call['tool']!r} is on the catalog's grandfather list, which knight run refuses until the milestone that builds its lane takes it off"], failure_class=failure.POLICY))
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
        # Read once: the command line, the container's limits and exec_sha256 all come from these bytes.
        prof, _, raw = profile.read(call["lane"], call["tool"], catalog_profile=call.get("profile"))
        values = prof.values(inputs)
        # A one-port profile reaches the port its typed input names, and only that port: the gate checks it and the guard opens it.
        egress_port = prof.egress_port(inputs)
        # The MCP server a lane mcp call reaches is the signed scope's entry for the call's target and this port.
        server = profile.mcp_server({**call, "egress_port": egress_port}, signed_scope)
        if server is not None:
            call["mcp_server"] = server
        if replays(prof) and not dry_run and not (reader is not None and reader.engagement == call["engagement"] and reader.unlocked):
            # The finding sits in sealed evidence, and the run loop never unwraps a root or asks for a passphrase:
            # Knight's own setup failed, so no run credential counts the refusal.
            return recorded(Result("refused", call, reasons=[NO_READER.format(engagement=call["engagement"])], failure_class=failure.INFRA_FATAL))
        replay = replay_request(call, prof, values, egress_port, reader)
        if replay is not None:
            slots |= replay[0]
            call["replay_of"] = replay[1]
        # An ai lane profile's endpoint path and shape, from the signed scope entry whose id the harness set on the call
        # and whose target is the call's.
        ai = ai_slots(call.get("ai_endpoint"), call.get("target"), signed_scope)
        slots |= ai
        # An mcp lane profile's server path and scheme, from the signed scope entry whose id the harness set on the call
        # from its target and port, and whose target is the call's.
        mcp = mcp_slots(call.get("mcp_server"), call.get("target"), egress_port, signed_scope)
        slots |= mcp
        # The call's family's own command line: nmap's carries -6 for family 6 (profile.family_args).
        template = prof.argv(inputs, slots, family=family)
        # A slot left unfilled would reach the container as its own braces, so such a call stops here.
        if not ai and any((m := profile.SLOT.match(arg)) and m.group(1) in profile.AI_SLOTS for arg in template):
            raise profile.ProfileError(NO_AI_ENDPOINT)
        if not mcp and any((m := profile.SLOT.match(arg)) and m.group(1) in profile.MCP_SLOTS for arg in template):
            raise profile.ProfileError(NO_MCP_SERVER)
    except (profile.ProfileError, findings.FindingError) as exc:
        return recorded(Result("refused", call, reasons=[str(exc)], failure_class=failure.POLICY))
    # No anchor, no knight run: the call's class is known now, and nothing has been looked up, claimed or spent. A dry
    # run asks too, so a plan batch is never signed for calls this host would refuse. The refusal is raised, not
    # recorded, as a call the harness cannot take at all; dispatch.execute_many asks before any call of a run, and
    # records as infra_fatal only a call refused here because the anchor went away while the run went on.
    try:
        pinned = anchor.require(prof.tool_class)
    except anchor.AnchorError as exc:
        raise RunError(str(exc)) from exc
    # Read once: the approval and batch checks and the recorded settings below take this read, so the waiver a call
    # is held to and the admin mode its commit records are one and the same.
    anchor_admin = pinned is not None and pinned.admin
    if not dry_run:
        refused = card_refusal()
        if refused is not None:
            return refused
    # Bound to the call's family too, so a signed approval or a batch item for one family never covers the other, though
    # approval.BOUND holds no family; a standing entry holds no args_sha256 and covers whichever family its target
    # matches, limited by the scope's address_families. A family 4 call hashes the bytes an older Knight hashed.
    digest = profile.args_sha256(template, family=family)
    if call.get("args_sha256") not in (None, digest):
        raise RunError("call args_sha256 does not match the profile's arguments for these inputs")
    call["args_sha256"] = digest
    try:
        # Set before the dry run returns, so batch signing and knight approve --call read it, and before the gate.
        # The catalog is read once too: the hash covers these bytes, and the gate judges the call against them.
        # So is the profile a lab name is looked up with when this one has no resolve step: the lookup runs that read.
        catalog_raw = binding.read_catalog()
        lookup_read = binding.resolver_read(prof)
        bound = binding.members(call["lane"], call["tool"], call.get("profile"), inputs, read=(prof, raw), catalog_raw=catalog_raw, resolver=lookup_read)
        call["exec_sha256"] = binding.digest(bound)
        # The most stdout this call keeps, from the members the hash covers, so the cap it runs under is the one it records.
        output_cap = binding.output_cap(bound)
    except binding.BindingError as exc:
        # A BindingError caused by one of CATALOG_UNREAD comes only from the hash's catalog read (binding.read_catalog
        # and binding._entry): the catalog changed after the grandfather read above, and its message gets the same care.
        if isinstance(exc.__cause__, CATALOG_UNREAD):
            result = catalog_refused(call, exc, argv=template)
        else:
            result = Result("refused", call, reasons=[str(exc)], argv=template, failure_class=failure.POLICY)
        if not dry_run:
            result.record = write_record(result, {"plan": ref, "call_id": call_id})
        return result
    lookup_prof = lookup_read[0] if lookup_read is not None else prof
    if egress_port is not None:
        call["egress_port"] = egress_port
    extra: dict[str, Any] = {"image": prof.data.get("image") or f"build:{prof.data.get('build')}", "profile_id": prof.data.get("id"), "exec_sha256": call["exec_sha256"], "plan": ref, "call_id": call_id}
    # The profile's MITRE ATT&CK technique ids, in its run record and its `call` entry, so a detection verdict can name
    # what each step tried. A call refused before this point, its profile unread or its hash unbuilt, carries null.
    extra["attack_ids"] = list(prof.attack)
    # Its MITRE ATLAS ids (an ai or mcp profile's, profile.ATLAS_LANES), from the loaded profile alone, only when it names
    # one: the run record takes `extra` whole, so a key set for every call would change every record's shape. Nothing
    # that reads attack_ids (the Joust, the ATT&CK Navigator layer) reads this.
    if prof.atlas:
        extra["atlas_ids"] = list(prof.atlas)
    if dry_run:
        return Result("dry_run", call, argv=template)
    # The input members the call pins, checked against their pinned hashes before anything is looked up, claimed or
    # started. A mismatch is Knight's own refusal: the call's inputs are the harness's, never the target's.
    checked: dict[str, bytes] = {}
    member_refusal = check_output_manifest(prof, output_cap) or check_input_members(prof, values, checked)
    # A wrapped call hands each checked member to its container as input frames, by the pin the call names; a call that
    # is not wrapped, or whose profile declares no sha256 input, sends none. What no control header can carry, an
    # empty member among it, is refused here as the harness's, before anything starts.
    sent = [(name, values[name], data) for name, data in checked.items()] if prof.output_manifest is not None else []
    if member_refusal is None and sent:
        try:
            wire.inputs_section([(name, pin, len(data)) for name, pin, data in sent])
        except wire.WireError as exc:
            member_refusal = f"the input members cannot go to the in-image wrapper: {exc}"
    # The member caps the call runs under, and what cut them when its cap leaves less than the profile declares: the
    # catalog's max_output_mb, or the harness's own cap. Reasons that name a member cap say which.
    declared = prof.output_manifest or {}
    cut_caps = container.member_caps(declared, output_cap)
    cut_by = None if cut_caps == declared else (f"the catalog's max_output_mb of {output_cap // binding.MIB} MiB" if output_cap != container.MAX_OUTPUT else f"the {output_cap} bytes Knight keeps of a call's output")
    if member_refusal is not None:
        refused = Result("failed", call, reasons=[member_refusal], argv=template, failure_class=failure.INFRA_FATAL)
        extra["failure"] = "harness"
        refused.record = write_record(refused, extra)
        return refused
    # An unbuilt edition refuses here too, not only in cli.main, so a library caller that runs a call the gate allows with
    # no approval (the one path that never reads passkey.settings) is refused and the refusal recorded before anything
    # reaches the network, the owner's proof lookups below included.
    try:
        passkey.edition()
    except passkey.PasskeyError as exc:
        unbuilt = Result("refused", call, reasons=[str(exc)], argv=template)
        unbuilt.record = write_record(unbuilt, extra)
        return unbuilt
    # The class the profile names is a gate input, judged against the tool's catalog minimum. A profile
    # that names none adds no key and the gate reads runc; the call and its claim carry no class, while the record's
    # runtime entry names the class the call ran under (runc when the profile names none).
    gate_class = {"isolation": prof.isolation} if "isolation" in prof.data else {}
    # The gate has no network, so the harness checks the owner's proof and hands the gate the result.
    prover = prover or authorize.Prover(public_key=public_key)
    verified_scope = prover.attach(verified_scope, call["target"])

    # The containers of the lookup or the tool last started, named here so a call that may still run can name them.
    may_run: list[str] = []

    def refuse(reasons: list[str], cls: str, stop_lane: bool = False, by_gate: bool = False, run_wide: bool = False) -> Result:
        result = Result("refused", call, reasons=reasons, argv=template, stop_lane=stop_lane, gate_refused=by_gate, run_wide=run_wide, failure_class=cls,
                        gate_no_answer=extra.get("gate_no_answer"))
        result.record = write_record(result, extra, may_run)
        return result

    def refuse_gate(verdict: gate.Decision) -> Result:
        # A gate that could not answer at all is infrastructure, never the gate's refusal (gate.ask); otherwise the
        # gate refused, at a decoy, for the whole run, or for a reason a target could steer.
        if verdict.no_answer:
            # A decoy refusal made without the policy's answer: the chain says why the gate's decision is absent.
            extra["gate_no_answer"] = verdict.no_answer
        if verdict.failure_class:
            # A lane stop is never dropped, whatever class the decision carries.
            return refuse(verdict.reasons, failure.DECOY if verdict.stop_lane else verdict.failure_class, verdict.stop_lane)
        if not verdict.stop_lane and len(verdict.reasons) == 1 and authorize.pinned_refused(verified_scope):
            # The one reason is an owner's proof Knight refused because a file it pins changed: Knight's own fault,
            # which no target caused and no retry mends.
            return refuse(verdict.reasons, failure.INFRA_FATAL, by_gate=True, run_wide=verdict.run_wide)
        if not verdict.stop_lane and len(verdict.reasons) == 1 and authorize.only_unknown(verified_scope):
            # The one reason is an owner's proof Knight could not check (decision 0014): no owner and no resolver
            # said no, so the refusal is Knight's own and no run credential counts it.
            return refuse(verdict.reasons, failure.INFRA_TRANSIENT, by_gate=True, run_wide=verdict.run_wide)
        cls = failure.DECOY if verdict.stop_lane else failure.POLICY if verdict.run_wide else failure.TARGET_CAUSED
        return refuse(verdict.reasons, cls, verdict.stop_lane, by_gate=True, run_wide=verdict.run_wide)

    def failed_run(exc: RunError, argv: list[str]) -> Result:
        # Knight killed the container at the profile's timeout, or could not run it: neither is the target's doing.
        timed_out = isinstance(exc.__cause__, subprocess.TimeoutExpired)
        result = Result("failed", call, reasons=[str(exc)], argv=argv, failure_class=failure.TOOL if timed_out else failure.INFRA_TRANSIENT)
        extra["failure"] = "knight_timeout" if timed_out else "harness"
        result.record = write_record(result, extra, may_run)
        return result

    # Whether a halt, a run stop or a lane stop answered one of the stop questions below for this call.
    stop_said: list[str] = []

    def stop_class() -> str:
        # A refusal that follows a stop: a lane stop a decoy caused, or the run's own stop or the halt.
        return failure.DECOY if extra.get("lane_stopped") and not extra.get("run_stopped") else failure.POLICY

    # Whether the caller's hold said stop, asked by every check before the commit after its own stops (execute). Never
    # once the commit is written, which sets start_entry: from there the call's outcome must close its start.
    held_said: list[str] = []

    def holding(under_lock: bool = False) -> bool:
        if held is None or "start_entry" in extra or not (ask_under_lock(held) if under_lock else held()):
            return False
        held_said.append(HELD_BEFORE_COMMIT)
        return True

    def held_back() -> Result:
        # Nothing of the call is in the chain and nothing is recorded: the dispatcher hands it back to the caller.
        return Result("refused", call, reasons=[HELD_BEFORE_COMMIT], argv=template, failure_class=failure.OPERATOR, held_back=True)

    # Built from the call, its record's extra fields, the two stop callbacks and the caller's hold alone, so the name
    # lookup and the tool ask the same questions, each before its guard starts and again once the guard is up.
    def stopped(guard_up: bool) -> str | None:
        why = _stopped(guard_up)
        if why:
            stop_said.append(why)
        return why

    def _stopped(guard_up: bool) -> str | None:
        if not guard_up:
            if audit.halted(call["engagement"]):
                return "engagement halted by kill switch before the tool started"
            # The last check before anything reaches the network: a run or lane stopped while this call waited does not start.
            halted_why = run_stopped() if run_stopped else None
            if halted_why:
                # The stop was decided once, by the run; this call only follows it.
                extra["run_stopped"] = True
                return halted_why
            stopped_why = lane_stopped() if lane_stopped else None
            if stopped_why:
                # The decoy stop was counted once, at the call that reached the decoy; this one only follows it.
                extra["lane_stopped"] = True
                return stopped_why
            return HELD_BEFORE_COMMIT if holding() else None
        # Starting the guard can take a while; a halt, a run stop or a lane stop in that time still stops the tool.
        halted_why = run_stopped() if run_stopped else None
        stopped_why = lane_stopped() if lane_stopped else None
        if audit.halted(call["engagement"]) or halted_why or stopped_why:
            extra["run_stopped"] = bool(halted_why)
            extra["lane_stopped"] = bool(stopped_why) and not halted_why
            return halted_why or stopped_why or "engagement halted by kill switch before the tool started"
        return HELD_BEFORE_COMMIT if holding() else None

    # A pause outlives the process that wrote it: the run id stays refused until the operator acknowledges it. The same
    # read counts the chain's halts, so the commit can tell a halt that came and went while the call prepared.
    paused, halts_seen = pause_check(call["engagement"], call["run_id"], public_key)
    if paused is not None:
        # A pause was counted once, when it was written; a call refused by it only follows it.
        if paused[1]:
            extra["run_stopped"] = True
        return refuse([paused[0]], paused[2])
    if holding():
        return held_back()

    if ref is not None:
        # What the call runs moved since its plan was made, or the plan predates the hash: the claim's own refusal,
        # given before the approval, the batch and the gate, so a signed or batched planned call after a profile edit
        # reads "plan again" like an unsigned one, and the operator's edit never reads as injection or counts.
        drifted = decision.exec_drift(call, ref, verified_scope)
        if drifted:
            extra["claim_refused"] = True
            return refuse([drifted], failure.POLICY)

    ledger = approval.Ledger(ledger_path or approval.default_ledger())
    spend: dict[str, Any] | None = None
    from_batch = False
    try:
        if approval_doc is not None:
            try:
                call["approval"] = approval.verify(approval_doc, call, verified_scope.get("operator"), public_key, verified_scope, pinned=pinned)
            except approval.ApprovalError as exc:
                return refuse([str(exc)], failure.POLICY)
            spend = approval_doc
        elif batch_doc is not None and ref is not None:
            # A batch speaks only for its plan's calls; an off-plan call in the same file runs on its own terms.
            try:
                call["approval"] = batch.expand(batch_doc, call, ref, verified_scope.get("operator"), public_key, verified_scope, pinned=pinned)
            except batch.BatchError as exc:
                return refuse([str(exc)], failure.POLICY)
            spend = call["approval"]
            from_batch = True
        if spend is not None:
            # The chain decides and the ledger is a second witness: either one naming the nonce refuses the call,
            # before its start, so a replay never reaches a lookup or a container.
            try:
                spent = approval.spent_at(audit.entries(call["engagement"]), spend["nonce"])
            except (audit.AuditError, UnicodeDecodeError) as exc:
                return refuse([f"the audit chain does not verify, so approval nonce {spend['nonce']} cannot be checked: {exc}"], failure.of_error(exc, failure.POLICY))
            if spent is not None:
                return refuse([already_spent(spend["nonce"], spent)], failure.POLICY)
            if ledger.is_spent(spend["nonce"]):
                return refuse([f"approval nonce {spend['nonce']} was already used"], failure.POLICY)
        if ref is not None:
            # Set here and nowhere else; the claim below refuses a call its plan did not choose.
            call["planned"] = True
            if "approval" not in call:
                # A rank its recorded plan lists as waiting for a signature, checked against the audit chain:
                # plan bookkeeping, refused before the gate like a claim, so it never reads as injection.
                waiting = decision.awaiting_signature(call, ref, verified_scope)
                if waiting:
                    extra["claim_refused"] = True
                    return refuse([waiting], failure.POLICY)
        # A call bound to this thread (observe.bind, knightd's pump) is named in its qualify stage, its opa eval in flight.
        with observe.stage("qualify"), observe.in_flight("opa eval"):
            # The daemon the signed scope plans for the call's lane, read with no Docker command (decision 0020, as amended).
            verdict = gate.ask({**call, **gate_class, "daemon": daemons.planned_role(call["lane"], verified_scope)}, verified_scope, catalog=catalog_raw)
        if not verdict.allow:
            return refuse_gate(verdict)
        try:
            # One spelling from here on, after the gate judged the call as given: an IPv4-mapped address is its IPv4
            # address in the record, the guard and the tool's {resolved_ip}, and a trailing dot leaves an address an
            # address. A zone is free text and refuses.
            target = addresses.canonical(gate_canonical(call["target"]))
        except addresses.AddressError as exc:
            return refuse([str(exc)], failure.TARGET_CAUSED)
        # The backend names its daemon first, once for the whole call: every image, lookup, guard and tool
        # container of this call goes to that one daemon. The network comes before the images, since only a lab
        # name needs the list scan's image; it asks the daemon nothing but a lab address's subnets. The daemon is the
        # one the signed scope names for the call's lane: knight-net for a web call when its web_daemon says so, and
        # never the lanes daemon in its place when knight-net's socket is not there (daemons.for_call).
        try:
            box = container.backend(daemons.for_call(call["lane"], verified_scope))
            network = network_for(target, box)
        except (RunError, daemons.DaemonError) as exc:
            # The backend or its daemon could not be reached or named: Knight's own, so no run credential counts it.
            return refuse([str(exc)], failure.INFRA_TRANSIENT)
        # Images next: after the gate says yes by name, so a refused call never builds anything, and before
        # any claim or spend, so a build that fails costs nothing. A build can take minutes; the halt and
        # lane stop are checked again after the guard is up.
        # A lab name is resolved by a list scan in the resolver's image (nmap's for a profile with no resolve
        # step of its own), and nmap is built from a folder too, so that image is ready here as well. A name
        # off the lab is looked up over DNS over HTTPS below and needs no image.
        # Each image is checked against the one exec_sha256 bound, the resolver's too: a build folder that changed
        # since the hash was taken is refused before anything is built (images.ready), and a pinned image must be the
        # string hashed. A third-party folder's image is never built here: images.ready only asks the daemon for its
        # tag's id and holds it against the manifest, raising images.NotInstalled. The resolver's image comes first,
        # then the tool's, then the guard's, so a third-party image is checked before an in-house one is built.
        try:
            with observe.stage("prepare"):
                lookup = network == lab.NETWORK and not gate.is_ip_literal(target)
                resolve_image = None
                if lookup and lookup_prof is not prof:
                    resolve_image = box.image(lookup_prof, call["engagement"], bound=bound["resolver"]["image"])
                    if "build" not in lookup_prof.data and resolve_image != bound["resolver"]["image"]:
                        raise images.SourceMoved(
                            f"the resolver image {resolve_image!r} is not {bound['resolver']['image']!r}, the one the call's exec_sha256 is bound to; nothing was run"
                        )
                image = box.image(prof, call["engagement"], bound=bound["image"])
                if "build" not in prof.data and image != bound["image"]:
                    raise images.SourceMoved(f"the image {image!r} is not {bound['image']!r}, the one the call's exec_sha256 is bound to; nothing was run")
                if lookup and lookup_prof is prof:
                    resolve_image = image
                guard_image = box.guard_image(call["engagement"], bound=bound["guard_image"])
                # The id the daemon gives each image the call readied, asked now, before any container: the record says
                # which images the daemon held when the call was let through, None for one it has no id for (a pinned image
                # it has not pulled). The daemon's own word, never what ran, and nothing runs by id (GA-032).
                image_ids = {"image_id": box.image_id(image), "guard_image_id": box.image_id(guard_image)}
                if resolve_image:
                    image_ids["resolve_image_id"] = box.image_id(resolve_image)
        except daemons.DaemonError as exc:
            return refuse([str(exc)], failure.INFRA_TRANSIENT)
        except images.SourceMoved as exc:
            # What runs is not what the approval, the batch or the standing entry was given for: refused before any
            # claim or spend. No target caused it.
            return refuse([str(exc)], failure.POLICY)
        except images.NotInstalled as exc:
            # Classed as the manifest check below classes the same reasons; a machine lock Knight cannot trust, read
            # again here, is supply.UNTRUSTED and policy, as binding.members refuses it above.
            why = str(exc)
            return refuse([why], failure.OPERATOR if why.startswith(f"{supply.NOT_INSTALLED}: ") else failure.POLICY)
        except (images.ImageError, guard.GuardError, profile.ProfileError) as exc:
            # An image that cannot be built fails the same way on the next try.
            return refuse([str(exc)], failure.INFRA_FATAL)
        extra["image"] = image
        if resolve_image:
            extra["resolve_image"] = resolve_image
        extra.update(image_ids)
        # A third-party tool runs only on the image knight tools install recorded: the id the daemon gives the tool's
        # image, and the resolver's for a lab name lookup, is held against the manifest before any claim or spend, so
        # a tool never installed, or an image rebuilt or retagged since, refuses here. An image built from a folder
        # with no tool.lock passes, and nothing runs by id (GA-032). A tool never installed is the operator's install
        # state, never the target's doing, so it is class operator, which no run credential counts: no manifest, no
        # row for the context, or a row whose tag the daemon holds no image for (a prune or a Docker reset, findings-C
        # row 15). An image that is there with another id, and a manifest or install record that exists and cannot be
        # trusted (supply.UNTRUSTED), can mean tampering, so they are policy and counted, and a run never retries a
        # tampered tool for free (decision 0039, notes of 2026-11-03 and 2026-11-05).
        not_installed = supply.installed_refusal(bound["image"], image_ids["image_id"])
        if not_installed is None and resolve_image and bound["resolver"] is not None:
            not_installed = supply.installed_refusal(bound["resolver"]["image"], image_ids["resolve_image_id"])
        if not_installed is not None:
            return refuse([not_installed], failure.OPERATOR if not_installed.startswith(f"{supply.NOT_INSTALLED}: ") else failure.POLICY)
        # Before any claim or spend, the chain names the tools in force when its last `tool_set` names another lock hash
        # or image id (GA-305a). Tools Knight cannot name are its own state, infra_fatal, which no run credential counts,
        # and here refuse only a call that runs a third-party image, its own or the resolver's: a call on Knight's own
        # images goes on with no entry. A tools chain that exists and cannot be trusted is
        # supply.UNTRUSTED and policy, counted, as at every other site. That is this
        # entry alone: a call whose exec_sha256 holds a third-party member, the nmap resolver of a profile with no
        # resolve step included, already depends on that member's machine lock and install record through
        # binding.members above. A chain that cannot take the entry refuses as the chain's other checks
        # do, and a lock that stayed held carries its class.
        third_party = supply.locked_build(bound["image"]) or bool(
            resolve_image and bound["resolver"] is not None and supply.locked_build(bound["resolver"]["image"]))
        # The image check and a build can take minutes: a hold that landed meanwhile ends the call before the tool set.
        if holding():
            return held_back()
        try:
            supply.record_tool_set(call["engagement"])
        except supply.ToolSetError as exc:
            if third_party:
                untrusted = str(exc).startswith(f"{supply.UNTRUSTED}: ")
                return refuse([str(exc)], failure.of_error(exc, failure.POLICY if untrusted else failure.INFRA_FATAL))
        except (audit.AuditError, UnicodeDecodeError) as exc:
            return refuse([f"the audit chain cannot take the tool set, so no call runs: {exc}"], failure.of_error(exc, failure.POLICY))
        # The call's budget before its commit starts now, the builds done: every step from here to the commit waits
        # for the smaller of its own limit and what is left (commit.Deadline). The hard deadline counts from the
        # budget's end, the latest the commit can land, so it is known before the first container and labels them all.
        budget = commit.Deadline()
        window_end = credential.window_end(verified_scope)
        hard = commit.hard_deadline(budget, prof.timeout_seconds, window_end)
        # Whether the hard deadline is the window end, so a tool cut or never started there was stopped by the window.
        window_bound = commit.window_bound(hard, window_end)
        try:
            # Once per call, after a build that can take minutes and before any claim or spend, so the daemon the
            # record, the chain and the claim name is the one the call's containers then run on.
            ident = box.identity()
        except daemons.DaemonError as exc:
            return refuse([str(exc)], failure.INFRA_TRANSIENT)
        extra["daemon"] = {k: ident[k] for k in ("name", "host", "id")}
        # The class and what the daemon registers for it, from the same reply, so a record says what the daemon offered
        # the call, a refused class's too.
        isolation_class = prof.data.get("isolation", profile.DEFAULT_ISOLATION)
        extra["runtime"] = runtime_record(ident, isolation_class)
        # Decided by the target, its network and the daemon alone, so before the run stop, the claim and the start:
        # a call refused here spends no plan rank, and no target caused it, so a run credential does not count it.
        refused_lookup = lookup_refusal(target, network, ident)
        if refused_lookup:
            extra["lookup_refused"] = True
            return refuse([refused_lookup], failure.INFRA_FATAL)
        # The profile's isolation class, judged on the same daemon reply and in the same place: a class this call's
        # guarded tool spec cannot run in (container.class_refusal: vm, and every gvisor call, since gvisor runs only
        # with no network) fails the call before the run stop, the claim and the start, so no plan rank is spent, no
        # container starts and the call never runs under a weaker class. Knight's own failure, which no target caused,
        # so a run credential does not count it. class_refusal answers first for every class the run loop meets, so
        # daemons.runtime_refusal is a second check that does not fire here; a direct backend call reaches it.
        refused_class = container.class_refusal(isolation_class, container.GUARDED) or daemons.runtime_refusal(ident, isolation_class)
        if refused_class:
            unavailable = Result("failed", call, reasons=[refused_class], argv=template, failure_class=failure.INFRA_FATAL)
            extra["failure"] = "harness"
            unavailable.record = write_record(unavailable, extra, may_run)
            return unavailable
        # A call on knight-net's daemon, by name or socket, runs only on the basis judged here, inside the call, on the
        # same reply and before the run stop, the claim and the start (decision 0020, as amended). Docker Desktop behind
        # its socket, and knight-net with no confinement under it, are Knight's own state, which no target caused, and
        # stop the run, since every later call would meet them too. A target off the lab is the scope's, so policy.
        if daemons.Daemon(ident["name"], ident["host"]).on_knight_net:
            # Fail closed: a reply that does not say it is not Docker Desktop is refused as Docker Desktop.
            if ident.get("desktop") is not False:
                extra["failure"] = "harness"
                return refuse([NET_DESKTOP], failure.INFRA_FATAL, run_wide=True)
            if network != lab.NETWORK:
                return refuse([NET_OFF_LAB], failure.POLICY, run_wide=True)
            # One daemon serves one engagement, and a spent one none: asked before the rows, so a daemon this
            # engagement may not use is never read. A stamp that cannot be read refuses.
            stamped = net_stamp_refusal(ident["id"], call["engagement"])
            if stamped:
                return refuse([stamped], failure.POLICY, run_wide=True)
            # The chain holds what the stamp's mark may not: an earlier call of this engagement on this daemon that ended
            # unstopped, or was refused for a failed row, each of which marks it spent. That mark may not have been
            # written, so it is tried again here. Written or not, this call is refused: the chain refuses it, and a mark
            # still missing is said beside that, as the call that could not write it said.
            chained = net_chain_refusal(ident["id"], call["engagement"])
            if chained:
                reason, cls, mark = chained
                unmarked = mark_net_spent(ident["id"], call["engagement"], mark) if mark else None
                return refuse([reason, *([unmarked] if unmarked else [])], cls, run_wide=True)
            basis, refused_basis = isolation_basis()
            if refused_basis:
                extra["failure"] = "harness"
                reasons = [refused_basis]
                if refused_basis.startswith(NET_ROWS_FAILED):
                    # A failed row marks the daemon for recreate (decision 0020, as amended). When the mark cannot be
                    # written, the second means is this refusal's own call entry: it names the daemon and gives the
                    # failed rows as its first reason, so net_chain_refusal refuses this engagement's next call on the
                    # daemon even once its rows pass, and that call retries the mark. It covers this engagement only:
                    # this call bound no stamp, so on a daemon no stamp names yet, another engagement's call is not
                    # refused once its rows pass (LIMITATIONS.md).
                    unmarked = mark_net_spent(ident["id"], call["engagement"], SPENT_ROWS.format(engagement=call["engagement"]))
                    reasons += [unmarked] if unmarked else []
                return refuse(reasons, failure.INFRA_FATAL, run_wide=True)
            bound = bind_net_stamp(ident["id"], call["engagement"])
            if bound:
                if bound[1] == failure.INFRA_FATAL:
                    extra["failure"] = "harness"
                return refuse([bound[0]], bound[1], run_wide=True)
            extra["isolation_basis"] = basis
        # A run paused or stopped while this call was checked or its image built: no claim, no approval spent.
        halted_why = run_stopped() if run_stopped else None
        if halted_why:
            extra["run_stopped"] = True
            return refuse([halted_why], failure.POLICY)
        if holding():
            return held_back()
        if family == 6 and network == lab.NETWORK:
            # Judged before the lab lookup, so a lab name on a lab network with no IPv6 subnet is recorded untested,
            # never a failed lookup a run credential would count.
            untested = family_refusal(call, prof, network, ident, box)
            if untested:
                extra["family_untested"] = True
                return refuse([untested], failure.POLICY)
        if network == lab.NETWORK and gate.is_ip_literal(target):
            try:
                refused_gateway = lab_gateway_refusal(call["target"], target, box.lab_gateways())
            except daemons.DaemonError as exc:
                # The daemon that placed the address on the lab moments ago failed to answer; no target steers that.
                return refuse([f"cannot check {call['target']!r} against the lab network's gateways: {exc}"], failure.INFRA_TRANSIENT)
            if refused_gateway:
                return refuse([refused_gateway], failure.TARGET_CAUSED)
        found: authorize.TargetAddress | None = None
        if network != lab.NETWORK and gate.is_ip_literal(target):
            if ipaddress.ip_address(target).version == 6:
                # An IPv4 address this IPv6 address carries in a form the gate does not fold still meets the scope's
                # decoys and exclusions, and a match is the target's refusal.
                carried, decoy = authorize.carried_tripwire(target, verified_scope)
                if carried:
                    return refuse([carried], failure.DECOY if decoy else failure.TARGET_CAUSED, stop_lane=decoy)
            try:
                # Knight's own networks are read on the daemon this call runs on, as the screen of a name reads them.
                refused_literal = literal_refusal(call["target"], target, lambda: authorize.own_networks(daemons.Daemon(ident["name"], ident["host"])), verified_scope)
            except Exception as exc:  # noqa: BLE001 - fail closed: without them an address inside the operator's network reads as public
                # Docker and this machine failed to answer, which no target steers, so the run credential never counts it.
                return refuse([f"cannot check {call['target']!r} against Knight's own networks: {exc}"], failure.INFRA_TRANSIENT)
            if refused_literal:
                return refuse([refused_literal], failure.TARGET_CAUSED)
        elif network != lab.NETWORK:
            # Looked up here, before the claim, so a resolver outage or a hostile answer spends no planned job and
            # starts nothing (decision 0023). The call's stops are asked before every request, and stopped(False)
            # marks a run or lane stop itself, so the run credential skips it.
            found = prover.target_address(call["target"], family=family, stopped=lambda: stopped(False))
            if held_said:
                return held_back()
            try:
                # Every answer of a lookup every resolver answered meets the decoys and exclusions, picked or not.
                # Knight's own networks are read on the daemon this call runs on, the one its identity named, and only
                # when the screen asks for them.
                refused_answer, decoy = authorize.screen(found, verified_scope, lambda: authorize.own_networks(daemons.Daemon(ident["name"], ident["host"])))
            except Exception as exc:  # noqa: BLE001 - fail closed: the answers are the target's zone's, so anything they cause refuses
                refused_answer, decoy = f"cannot screen the answers for {call['target']!r}: {type(exc).__name__}: {exc}", False
                found.family_untested = False
            if found.record is not None:
                # Every resolver's answers, both families as the screen marked them, and every query sent; the record's
                # hash in the chain's `call` entry binds it. A name refused before any request has none.
                extra["resolve"] = {"network": network, **found.record}
            if refused_answer:
                if found.family_untested:
                    extra["family_untested"] = True
                if decoy:
                    cls = failure.DECOY
                elif stop_said:
                    cls = stop_class()
                elif found.failure_class:
                    # Knight could not ask a resolver or read its own networks; no target caused it (decision 0023).
                    cls = found.failure_class
                else:
                    cls = failure.POLICY if found.family_untested else failure.TARGET_CAUSED
                return refuse([refused_answer], cls, stop_lane=decoy)
            # The last request, its validation and the screen's reads of Docker and this machine can take a while; a
            # halt, a run stop or a lane stop that came meanwhile refuses here, before the claim and the spend.
            stopped_why = stopped(False)
            if stopped_why:
                return held_back() if held_said else refuse([stopped_why], stop_class())
        expect = batch_doc.get("plan_entry") if batch_doc is not None else None
        expect_entry = expect if type(expect) is int else None
        if ref is not None:
            # Read only, where an older Knight wrote the claim, so a call its plan refuses reaches no lookup and
            # no container. The commit asks again under the chain's write lock, and that answer decides. A family 6
            # call meets it as any other; one with no IPv6 path was refused before it, on the lab, or is after the
            # second gate ask, before the claim (ipv6_path_refusal).
            try:
                early = commit.check(audit.entries(call["engagement"]), call, nonce=None, ref=ref, verified_scope=signed_scope, expect_entry=expect_entry)
            except (audit.AuditError, UnicodeDecodeError) as exc:
                # A plan's bookkeeping refused this call, not the policy, so a run credential does not count it; a
                # chain whose lock stayed held carries the lock's class.
                extra["claim_refused"] = True
                return refuse([str(exc)], failure.of_error(exc, failure.POLICY))
            if early.reason is not None:
                extra["claim_refused"] = True
                return refuse([early.reason], failure.POLICY)
            # The plan record this check read stays out of the call's record: only a commit that went through names a
            # plan entry (commit_call), so a call refused later never reads as the work that held that rank.
        refused, overridden = rootless_refusal(prof, ident, allow_rootful, basis=extra.get("isolation_basis"))
        if refused:
            return refuse([refused], failure.POLICY)
        if overridden:
            extra["rootful_override"] = True
        if network == lab.NETWORK and not gate.is_ip_literal(target):
            # Where the name is looked up, written once the lookup is tried, so a lookup a stop or its guard ended
            # still names it; the record's hash in the chain's `call` entry binds it.
            extra["resolve"] = {"via": "docker", "network": network, "nameserver": guard.EMBEDDED_RESOLVER, "port": guard.DNS_PORT}
        try:
            if found is not None and found.address is not None:
                # The lowest address of the call's family every resolver returned: the one the gate judges again and
                # the guard opens.
                address = found.address
            else:
                # An address is its own; a lab name is looked up here, behind its guard.
                lookup = f"knight-{call_id}-{attempt}-resolve"
                may_run[:] = [lookup, f"{lookup}-guard"]
                address = resolve(
                    prof, target, network, call["run_id"], call["engagement"], resolve_image, backend=box, lane=call["lane"], guard_image=guard_image,
                    stopped=stopped, name=lookup, call_id=call_id, attempt=attempt, budget=budget, deadline=hard, window_end=window_end,
                    lookup=lookup_prof, family=family,
                )
        except NotResolvedError as exc:
            # The lookup carries the call's lane, so a halt or a lane stop kills it in flight as it kills a tool, and a
            # killed lookup finds no address. Then the stop answers for the call, as once a tool ran: halted, never
            # an unmarked refusal a run credential would count against the whole run.
            stopped_why = lane_stopped() if lane_stopped else None
            if not (audit.halted(call["engagement"]) or stopped_why):
                return refuse([str(exc)], failure.TARGET_CAUSED)
            if stopped_why:
                extra["lane_stopped"] = True
            why = f"{stopped_why}; this call's name lookup was killed" if stopped_why else "the engagement was halted while the name lookup ran; its container was killed"
            result = Result("halted", call, reasons=[why], argv=template, failure_class=failure.DECOY if stopped_why else failure.POLICY)
            result.record = write_record(result, extra)
            return result
        except container.UnstoppedError as exc:
            # The lookup's container or its guard may still run, and the call is marked unstopped. No commit was
            # written, so no start, claim or address is held: a halt kills the containers by their labels, and once
            # this process frees the call's lease knight reconcile removes them as orphans by their knight.call label.
            # A lookup stopped before it started is still refused; one that ran fails as a tool run does.
            extra["unstopped"] = True
            if not exc.ran:
                return refuse([str(exc)], failure.INFRA_TRANSIENT)
            return failed_run(exc, template)
        except (RunError, guard.GuardError, daemons.DaemonError, commit.BudgetSpent) as exc:
            # A stop the lookup asked about refuses as that stop, and the caller's hold hands the call back; anything
            # else is the guard or the daemon failing, or the call's budget running out before its commit.
            if held_said:
                return held_back()
            return refuse([str(exc)], stop_class() if stop_said else failure.INFRA_TRANSIENT)
        call["resolved_address"] = address
        # A name's owner can point it anywhere, so in letter mode, and in internal mode outside the free ranges, the address needs its owner's proof too.
        verified_scope = prover.attach_address(verified_scope, address, call.get("target"))
        with observe.in_flight("opa eval"):
            # Now the daemon the call's identity names by its socket, the one its containers run on.
            verdict = gate.ask({**call, **gate_class, "daemon": daemons.role(daemons.Daemon(ident["name"], ident["host"]))}, verified_scope, catalog=catalog_raw)
        if not verdict.allow:
            return refuse_gate(verdict)
        if family == 6 and network != lab.NETWORK:
            # Judged by the gate in its own family, and with no IPv6 path or no family 6 arguments refused here, before
            # the claim: no plan rank, approval or slot is spent, and the run credential does not count it.
            untested = family_refusal(call, prof, network, ident, box)
            if untested:
                extra["family_untested"] = True
                return refuse([untested], failure.POLICY)
        # What let the call through, so the attempt log lists work that ran without a signature for it.
        extra["approval_basis"] = verdict.approval_basis
        if verdict.approval_basis == "signed" and from_batch:
            # One signature over the plan, not one over this call: the log keeps the difference.
            extra["approval_basis"] = "batch"
        # The class of the refusal the commit returned, once it has.
        commit_refused: list[str] = []

        def commit_call(source: dict[str, str | None] | None = None) -> str | None:
            # The call's one chain entry, its claim, spend and start (commit.py), called by box.run once the tool's guard
            # is up and the stop asked again, just before the tool. It returns why the call may not start, or None.
            # `source` is the address the guard gives the tool, or null with why (container.Commit), recorded as handed.
            # The caller's hold is asked here, before the passkey settings and the start, the call's first writes, and
            # last under the chain's lock once the commit's check has passed (`checked`).
            if holding():
                return HELD_BEFORE_COMMIT
            data: dict[str, Any] = {}
            # The class of a refusal the check gave one, a busy address's infra_transient; any other is policy.
            classed: list[str] = []
            # Who signed, with what, and a hash of the whole signature object (decision 0013).
            signer = dict(call["approval"].get("signer") or {}) if spend is not None else {}
            if spend is not None:
                try:
                    # The passkey settings in force, recorded again when they changed since the last record. Before the
                    # commit: a settings file that cannot be read refuses the call and leaves the approval unspent.
                    passkey.record_policy(call["engagement"], passkey.settings(pinned), force=signer.get("kind") == passkey.WEBAUTHN)
                except (passkey.PasskeyError, audit.AuditError) as exc:
                    commit_refused.append(failure.of_error(exc, failure.POLICY))
                    return str(exc)

            def checked(entries: list[dict[str, Any]]) -> str | None:
                # Under the chain's write lock: it reads and never appends (commit.py), so of two runs racing on one
                # approval or one plan rank exactly one commits, and a chain that does not verify commits nothing. The
                # halt file and the clocks are read here too, at the last moment before the tool.
                verdict = commit.check(
                    entries, call, nonce=spend["nonce"] if spend is not None else None, ref=ref, verified_scope=signed_scope, expect_entry=expect_entry,
                    halted=audit.halted(call["engagement"]), halts_seen=halts_seen, window_now=credential._now(), approval_now=approval._now(),
                    address=address, per_target=per_target, budget=budget,
                )
                if verdict.reason is not None:
                    if verdict.failure_class is not None:
                        classed.append(verdict.failure_class)
                    if verdict.claim_refused:
                        # A plan's bookkeeping refused this call, not the policy, so a run credential does not count it.
                        extra["claim_refused"] = True
                    return verdict.reason
                # knight-net's chain check once more, on this verified chain under its lock: an entry written since the
                # check before the claim, as knight reconcile's abandon of a start whose lease it held, still refuses.
                if daemons.Daemon(ident["name"], ident["host"]).on_knight_net:
                    late = net_commit_refusal(entries, ident["id"], call["engagement"])
                    if late:
                        classed.append(late[1])
                        return late[0]
                # The caller's hold, asked once more now the check has passed and before the start is built: a pause
                # that landed while this append waited for the lock hands the call back, with nothing written for it.
                if holding(under_lock=True):
                    return HELD_BEFORE_COMMIT
                spent_by: dict[str, Any] | None = None
                if spend is not None:
                    # The signature counter is stored only now that the commit goes ahead: a call handed back above
                    # stores none, so its rerun with the same approval reads no counter that did not go up. It is a
                    # file write alone, and takes no lock.
                    warning = passkey.note_counter(signer)
                    if warning:
                        signer["counter_warning"] = warning
                    spent_by = {"nonce": spend["nonce"], "batch": spend["batch"]["nonce"] if from_batch else None, "signer": signer}
                # The plan record the claim was checked against, so the attempt log ties the call to it.
                plan = {**ref, "entry": verdict.claim["plan_entry"]} if ref is not None and verdict.claim is not None else None
                data.update(commit.entry_data(call, daemon=extra["daemon"], plan=plan, address=address, claim=verdict.claim, spend=spent_by, call_id=call_id, deadline=hard, anchor_admin=anchor_admin,
                                                anchor_sha256=pinned.sha256 if pinned is not None else None, source=source))
                return None

            try:
                with observe.stage("commit"), observe.in_flight("chain lock wait"):
                    started = audit.append(call["engagement"], audit.CALL_STARTED, data, check=checked)
            except audit.AuditError as exc:
                # Nothing is written: refused with the chain's or the check's words, and a lock that stayed held, or an
                # address another commit holds, carries its own class, infra_transient, which no run credential counts.
                commit_refused.append(classed[0] if classed else failure.of_error(exc, failure.POLICY))
                return str(exc)
            extra["start_entry"] = started["seq"]
            # The call entry and the run record carry the source address of a call that committed; any other has null, as
            # has a committed call whose guard's address could not be read, whose start entry's `source.reason` says why.
            extra["source_address"] = source.get("address") if source is not None else None
            if ref is not None:
                extra["plan"] = data["plan"]
            if spend is not None:
                try:
                    # The second witness, after the chain: a failure here still refuses, and the commit stands, so a
                    # crash between the two writes leaves the nonce spent.
                    ledger.spend(spend)
                except approval.ApprovalError as exc:
                    commit_refused.append(failure.POLICY)
                    return str(exc)
            return None

        argv = prof.argv(inputs, {**slots, "resolved_ip": address}, family=family)
        egress = {"network": network, "allowed": address, "port": egress_port}
        isolation = container.Isolation(
            network, call["run_id"], call["engagement"], call["lane"], allowed=address, port=egress_port, guard_image=guard_image, call_id=call_id, attempt=attempt,
            deadline=hard, until=commit.guard_until(hard, window_end), isolation=isolation_class, max_output=output_cap,
        )
        if cut_by is not None:
            # The cap the member ran under, which the control header handed the wrapper, when the call's cap cut it
            # from the profile's: written only then, since the profile's own cap is bound by exec_sha256 already.
            extra["member_caps"] = cut_caps
        tool_name = f"knight-{call_id}-{attempt}"
        may_run[:] = [tool_name, f"{tool_name}-guard"]

        def halt(why: str, cls: str, proc: subprocess.CompletedProcess[bytes] | None) -> Result:
            # A tool a halt, a lane stop or the run's own stop killed, or one that ran into the window end: what it
            # wrote is stored, never parsed. A tool that declares `output` keeps nothing: its stream is trusted only once
            # every frame verifies, and a killed tool never reaches a verified final frame, so storing what it wrote
            # would put unverified tool bytes into evidence the chain vouches for. The capture read its frames before
            # the halt was known, and what it sealed under temporary names is removed, never linked (FramedCapture).
            result = Result("halted", call, reasons=[why], argv=argv, exit_code=proc.returncode if proc is not None else None, failure_class=cls)
            if proc is not None and prof.output_manifest is not None:
                extra["output"] = "framed"
            elif proc is not None and proc.stdout:
                result.evidence_sha256 = store_evidence(call["engagement"], proc.stdout[:output_cap])
            result.record = write_record(result, extra)
            return result

        # A framed call's stdout goes to the frame reader as the capture reads it, and each member it verifies is sealed
        # under a temporary name that only a call classed done below links; every other way out removes them.
        capture = FramedCapture(call["engagement"], cut_caps, prof.may_be_empty) if prof.output_manifest is not None else None
        if capture is not None:
            kept.callback(capture.discard)
        # No tool runs past its hard deadline, which is never past the window end: box.run cuts the profile's timeout to
        # the seconds left before it, measured once the commit is written, and starts no tool once it has passed. The guard's
        # docker commands wait only for what is left of the budget.
        try:
            outcome = box.run(
                prof, argv, image, isolation, name=tool_name, timeout=prof.timeout_seconds, stopped=stopped, deadline=hard, clock=lambda: credential._now(),
                commit=commit_call, step=budget.step, **({} if capture is None else {"consume": capture}), **({"inputs": sent} if sent else {}),
            )
        except (guard.GuardError, daemons.DaemonError, commit.BudgetSpent) as exc:
            return refuse([str(exc)], failure.INFRA_TRANSIENT)
        except RunError as exc:
            extra["egress"] = egress
            unstopped = isinstance(exc, container.UnstoppedError)
            if unstopped:
                # The tool or its guard may still run: a committed start stays open until a halt reaches the daemon or
                # knight reconcile confirms the kill and writes a `slot_release`.
                extra["unstopped"] = True
            if exc.window_cut and window_bound:
                # The tool ran into the window end and was killed there: the window stopped it, as a halt would. A cut at
                # a hard deadline before the window end is the tool's own timeout, as the profile's would be.
                extra["cause"] = credential.WINDOW_CLOSED
                ended = f"the engagement window ended at {verified_scope['window']['end']} while the tool ran"
                return halt(f"{ended}: {exc}" if unstopped else f"{ended}; this call's container was killed", failure.POLICY, None)
            return failed_run(exc, argv)
    finally:
        ledger.close()
    if outcome.unstopped:
        extra["unstopped"] = True
    if outcome.cleanup:
        # The tool finished and its output is kept; why its guard may still stand goes beside it.
        extra["cleanup"] = outcome.cleanup
    if outcome.guarded:
        extra["egress"] = egress
    if outcome.closed and not window_bound:
        # A hard deadline before the window end passed before the tool started, which only a wall clock that jumped (a
        # sleep of the host) can do: Knight's own timing. `closed` comes from the check before the commit or the one
        # after it. Before it nothing was spent, so the call can be run again; after it the plan rank and the approval
        # nonce stay spent, and this refusal's call entry names the start and closes it.
        return refuse([f"the call's hard deadline {hard.strftime(commit.DEADLINE_FORMAT)} passed before its tool started"], failure.INFRA_TRANSIENT)
    if outcome.closed:
        # The window ended before the tool started, found by the check before the commit or the one after it: the
        # window stopped the call. After a commit the plan rank and the approval nonce stay spent, and this call entry
        # names the start and closes it.
        extra["cause"] = credential.WINDOW_CLOSED
        said = f"the engagement window ended at {verified_scope['window']['end']} before the tool started"
        # A guard whose removal was not confirmed is named, as a stopped call names it.
        return halt(f"{said}: {outcome.stopped}" if outcome.unstopped else said, failure.POLICY, None)
    if outcome.stopped and held_said:
        # The caller's hold said stop before the commit, which wrote nothing: the call is handed back, once its guard is
        # confirmed gone. A guard whose removal was not confirmed may still stand under the name the call's next attempt
        # would use, so that call is refused and recorded, as the name lookup's path records it.
        return refuse([outcome.stopped], failure.INFRA_TRANSIENT) if outcome.unstopped else held_back()
    if outcome.stopped:
        # A refusal the commit returned is the commit's, with its own class; any other is a stop.
        return refuse([outcome.stopped], commit_refused[0] if commit_refused else stop_class())
    proc = outcome.proc
    extra["seconds"] = outcome.seconds
    stopped_why = lane_stopped() if lane_stopped else None
    halted = audit.halted(call["engagement"])
    # Asked once, now the tool has returned: whether the run's own stop killed its running work, and why.
    killed = run_killed() if run_killed is not None and not (halted or stopped_why) else None
    if halted or stopped_why or killed:
        why = "the engagement was halted while the tool ran; its container was killed" if not stopped_why else f"{stopped_why}; this call's container was killed"
        if killed:
            extra["cause"] = killed[0]
            why = f"{killed[1]}; this call's container was killed"
        return halt(why, failure.DECOY if stopped_why else failure.POLICY, proc)
    # A framed call's capture handed its stdout on and kept none, so its size is what the capture read.
    if (len(proc.stdout) if capture is None else capture.seen) > output_cap:
        result = Result("failed", call, reasons=[f"output larger than {output_cap} bytes was discarded"], argv=argv, exit_code=proc.returncode, failure_class=failure.TOOL)
        extra["failure"] = "output_cap"
        result.record = write_record(result, extra)
        return result
    extra["output"] = "unwrapped" if prof.output_manifest is None else "framed"
    memory = outcome.memory
    unread = None
    if memory is None or memory.oom_killed is None:
        unread = f"cannot read whether the memory limit killed a process: {memory.why if memory is not None else 'the backend gave no record'}"
    if unread is not None and (proc is None or proc.returncode not in DOCKER_EXITS):
        # Docker's record of a memory kill in the tool's container could not be read (container.MemoryRecord), so
        # Knight cannot say whether a process the tool ran was killed for memory while the tool went on: the call fails
        # closed as Docker's, and nothing the tool wrote is parsed. An unwrapped call's stdout is stored as its evidence
        # and any stderr beside it, as on the failed path below. A framed call's members are never linked, so they are
        # removed as any failed framed call's are (FramedCapture.discard) and only its stderr is kept. Why goes in the
        # sealed record.
        result = Result("failed", call, reasons=["cannot read whether the memory limit killed a process"], argv=argv, exit_code=proc.returncode,
                        failure_class=failure.INFRA_TRANSIENT)
        result.detail = [unread]
        if capture is None:
            result.evidence_sha256 = store_evidence(call["engagement"], proc.stdout)
        if proc.stderr:
            extra["stderr_sha256"] = store_evidence(call["engagement"], proc.stderr)
        extra["failure"] = "docker"
        result.record = write_record(result, extra)
        return result
    # docker run's own exits (DOCKER_EXITS) with no record to read: the daemon refused the create, so no container
    # exists, or failed the start and wrote a State of its own. The call is classed by that exit below, as Docker's,
    # with docker's stderr kept and nothing parsed, and why the record could not be read goes beside it.
    # Docker recorded that the memory limit killed a process in the container: the call fails whatever the tool exited,
    # and below nothing of its stream is linked and nothing it wrote is parsed.
    oom = memory is not None and memory.oom_killed is True
    # A tool that declares `output` writes its members in frames: the capture read and verified each as it arrived and
    # sealed it under a temporary name, and none is linked or parsed until the call is classed here: a violation fails
    # the call as the tool's with nothing linked. A framed tool that exited non-zero, was killed or never started under
    # docker run is classed by that exit below, and nothing of its stream is linked; so is one Docker recorded a memory
    # kill in. Which of the two ways the tool wrote is named above, before the memory record is judged.
    if capture is not None and sent and proc.returncode == wire.INPUT_REFUSED and capture.seen == 0:
        # The wrapper found an input member that is not the one the harness checked and pinned, and wrote no frame: the
        # tool never started. The call fails as the tool's, as a broken manifest does, and is never counted.
        result = Result("failed", call, reasons=[WRAPPER_REFUSED], argv=argv, exit_code=proc.returncode, failure_class=failure.TOOL)
        result.reason_code = OUTPUT_MANIFEST
        extra["failure"] = "output_manifest"
        if proc.stderr:
            extra["stderr_sha256"] = store_evidence(call["engagement"], proc.stderr)
        result.record = write_record(result, extra)
        return result
    if capture is not None and proc.returncode == 0 and not oom:
        broke = capture.error
        if broke is None and capture.fault is not None:
            raise capture.fault
        if broke is None and (capture.end is None or capture.end.status != proc.returncode or capture.end.kill):
            broke = _status_error(capture.end, proc.returncode)
        if broke is not None:
            why = broke.reason
            if why == "oversize" and cut_by is not None:
                ((name, cap),) = cut_caps.items()
                why += f"; its member cap was {cap} bytes, which {cut_by} cut from the profile's {declared[name]}"
            result = Result("failed", call, reasons=[f"the tool's output broke its declared manifest: {why}"], argv=argv, exit_code=proc.returncode, failure_class=failure.TOOL)
            # The full message can quote what the tool wrote, so it stays in the sealed run record (decision 0022, item 10).
            result.detail, result.reason_code = [f"the tool's output broke its declared manifest: {broke}"], OUTPUT_MANIFEST
            extra["failure"] = "output_manifest"
            result.record = write_record(result, extra)
            return result
    result = Result("done" if proc.returncode == 0 and not oom else "failed", call, argv=argv, exit_code=proc.returncode)
    # What the parser reads: the whole output, or the one member a profile with a parser declares.
    output = proc.stdout if capture is None else capture.first or b""
    if capture is None:
        result.evidence_sha256 = store_evidence(call["engagement"], proc.stdout)
    elif proc.returncode == 0 and not oom:
        # Every frame verified and the final frame matched the exit: only now does any member take its keyed name.
        extra["members"] = capture.link()
        result.evidence_sha256 = extra["members"][0]["sha256"]
    if proc.stderr:
        extra["stderr_sha256"] = store_evidence(call["engagement"], proc.stderr)
    if proc.returncode != 0 or oom:
        # A framed call's kill frame says why the in-image wrapper killed the tool: past a member cap, which names that
        # cap and what cut it, or at its deadline, after a lost heartbeat, a forwarded SIGTERM or a stdout still held.
        # Docker's record of a memory kill comes first, and is the tool's exit as today's 137 is.
        reason, extra["failure"] = _exit_reason(proc.returncode, capture, cut_caps, cut_by, declared, oom=oom)
        result.reasons = [reason]
        # docker run's own exits are the daemon failing, never the tool.
        result.failure_class = failure.INFRA_TRANSIENT if proc.returncode in DOCKER_EXITS and not oom else failure.TOOL
        if unread is not None:
            result.detail = [unread]
    elif prof.data.get("parser"):
        try:
            entry = parsers.get(prof.data["parser"])
            # Named before the parse, so a call whose output is refused names its parser too; the chain entry covers it through the record's hash.
            extra["parser"] = entry.name
            # Which sandbox the parse runs in (sandbox.py): `seatbelt` on macOS, `none` where the parser runs in this process.
            extra["parser_sandbox"] = sandbox.backend()
            # Through the sandbox, whose parent checks every record against its parser's declared fields before anything reads it.
            with observe.stage("collect"):
                records = sandbox.parse(entry, output)
            # The route is decided here, from _BRANCHED and never ROUTED_FIELDS, before the scrub, so a call refused as
            # unrouted stores nothing its parser returned but the raw evidence.
            routed = entry.record_field in _BRANCHED
            fields = loot.FIELDS.get(entry.name)
            if fields and routed:
                # A session value or other secret the target sent moves to the loot store and the record keeps a handle (loot.py);
                # the raw output above is stored whole, so the chain's evidence hash is still the tool's own bytes.
                records, _ = loot.scrub(call["engagement"], call["run_id"], call["tool"], records, fields)
        except sandbox.SandboxViolation:
            # The parser reached for something its sandbox denies. Output the target wrote can steer it there, and so can a
            # change to a parser, or to a library it loads, that needs a file, a sysctl or a Mach service the profile does
            # not allow: both are recorded the same way, so counting this toward the pause has to tell them apart first.
            # The reason is fixed, so no text the parser saw reaches the chain.
            result.status = "failed"
            result.reasons = ["the parser tried something its sandbox denies; nothing it returned is used"]
            extra["failure"] = "sandbox_violation"
            result.failure_class = failure.TARGET_CAUSED
        except sandbox.SandboxError as exc:
            # The sandbox failed its self-test, could not name the parser to the child, could not resolve the Knight home
            # or could not start the child, or the child crashed, ended with a status other than 0 (past its CPU limit,
            # say), passed a cap or the deadline, or broke the wire: Knight's own fault, counted by nothing, as a field
            # error.
            result.status = "failed"
            result.reasons = [f"the parse failed in its sandbox: {exc}"]
            extra["failure"] = "harness"
            result.failure_class = failure.INFRA_FATAL
        except parsers.FieldError as exc:
            # The parser returned a record its declaration does not allow: Knight's own fault, so neither the injection
            # pause nor a run credential counts it (decision 0039).
            result.status = "failed"
            result.reasons = [f"the parser returned a record its declared fields do not allow: {exc}"]
            extra["failure"] = "harness"
            result.failure_class = failure.INFRA_FATAL
        except parse.ParseError as exc:
            result.status = "failed"
            # The parser's message can quote the output, such as the root tag it did not expect.
            result.reasons, result.detail, result.reason_code = ["parser refused the output"], [f"parser refused the output: {exc}"], PARSER_REFUSED
            extra["failure"] = "parser"
            result.failure_class = failure.TARGET_CAUSED
        except loot.LootError as exc:
            # Without the store the secret would stay in the record, so the call fails and nothing parsed is kept.
            result.status = "failed"
            result.reasons = [f"the loot store refused a secret the output carried: {exc}"]
            extra["failure"] = "harness"
            # Knight's own store failed, not the target, so nothing counts it (decision 0039).
            result.failure_class = failure.INFRA_TRANSIENT
        else:
            # The planner refers to hosts by the in-scope name, the gate approved the address.
            named = [{"target": call["target"], **r} for r in records]
            foreign = foreign_addresses(records, address)
            # Each routed field has its own branch (_BRANCHED); any other field fails the call first, unscrubbed and
            # before the foreign-address branch, so its records reach no Result attribute, no loot object and no reason.
            if not routed:
                # A field no branch below routes (REFUSED_FIELDS, or one nobody routed) never reaches the asset inventory.
                # Knight's wiring is at fault whatever the target sent, so nothing counts it, and the chain keeps fixed words only.
                result.status = "failed"
                extra["failure"] = "harness"
                result.failure_class = failure.INFRA_FATAL
                result.reasons, result.reason_code = [UNROUTED_REASON], UNROUTED_FIELD
            elif entry.record_field == "pages":
                result.pages = named
            elif entry.record_field == "alerts":
                origin = {"scheme": values.get("scheme"), "port": values.get("port")}
                extra["origin"] = origin
                others = foreign_origins(records, call["target"], address, origin)
                if others:
                    # An alert about another host or port speaks for a place this call never reached, so the report is the target's word alone.
                    result.status = "failed"
                    extra["failure"] = "parser"
                    result.failure_class = failure.TARGET_CAUSED
                    result.reasons = [f"the scanner's report names {counted(len(others), 'origin', 'origins')} the gate did not approve for this call; nothing from it is used"]
                    result.detail = [f"the scanner's report names {', '.join(others)}, an origin the gate did not approve for this call; nothing from it is used"]
                    result.reason_code = FOREIGN_ORIGINS
                else:
                    result.alerts = named
            elif entry.record_field == "responses":
                # The hash of the request this call was built to send, from the finding it replays (replay_request).
                otherwise = replayed_otherwise(records, (call.get("replay_of") or {}).get("request_sha256"))
                if otherwise:
                    # The tool says it wrote a request other than the one the gate approved, so nothing it got back speaks for that request.
                    result.status = "failed"
                    extra["failure"] = "parser"
                    result.reasons = [f"the replay tool wrote a request other than the one built for this call (send {', '.join(map(str, otherwise))}); nothing from it is used"]
                else:
                    result.responses = named
            elif entry.record_field == "probes" and not foreign:
                # A probe record names no address, so the foreign check below holds for these as for every other
                # record: one that named another address would fall to it.
                asked = values.get("probes")
                if any(not isinstance(r.get("probe"), str) or r["probe"].partition(".")[0] != asked for r in records):
                    # garak/run runs only the module the call's probes input names, so a record of any other module
                    # is the tool's word alone, as another address is: the call fails and files none of them.
                    result.status = "failed"
                    extra["failure"] = "parser"
                    result.failure_class = failure.TARGET_CAUSED
                    result.reasons = [UNASKED_PROBES_REASON]
                else:
                    result.probes = named
            elif entry.record_field == "inventory" and not foreign:
                # An inventory record names no address either, so the foreign check below holds for these too.
                # The server it was read from, in the sealed record alone: the slots run.mcp_slots filled for this call
                # and the id the harness set on it, never a word of the output.
                extra["origin"] = {"scheme": mcp.get("mcp.scheme"), "port": egress_port, "path": mcp.get("mcp.path"), "server": call.get("mcp_server")}
                result.inventory = named
            elif foreign:
                # Output that names another address speaks for a host this call never touched, so it is the target's word alone.
                result.status = "failed"
                extra["failure"] = "parser"
                result.failure_class = failure.TARGET_CAUSED
                result.reasons = [f"the tool's output names {counted(len(foreign), 'address', 'addresses')} the gate did not approve for this call; nothing from it is used"]
                result.detail = [f"the tool's output names {', '.join(foreign)}, an address the gate did not approve for this call; nothing from it is used"]
                result.reason_code = FOREIGN_ADDRESSES
            else:
                # Only the assets field reaches here: _BRANCHED admits six fields and the arms above take the other five.
                result.assets = named
    result.record = write_record(result, extra)
    return result


def _vouched_lists(engagement: str, run_id: str, field_name: str) -> list[list[dict[str, Any]]]:
    """The `field_name` list of every finished call of one run that the engagement's audit chain vouches for, in chain order.

    Only records the chain names are read (records.Reader.vouched_records), so a
    file planted in the run folder, or one another engagement wrote under the
    same run id, is never listed. A record that holds the field must still
    find its stored evidence, as the graph requires.
    """
    if not isinstance(engagement, str) or not paths.safe_id(engagement):
        raise RunError(f"engagement id {engagement!r} cannot name an audit chain")
    if not isinstance(run_id, str) or not paths.safe_id(run_id):
        raise RunError(f"run id {run_id!r} cannot name a run")
    found = False
    out: list[list[dict[str, Any]]] = []
    try:
        reader = records.open(engagement)
        _, vouched = reader.vouched_records(run_id=run_id)
        for _entry, data, body in vouched:
            found = True
            held = body.get(field_name)
            if held is None:
                continue
            if not isinstance(held, list) or not all(isinstance(item, dict) for item in held):
                raise RunError(f"record {data['record']} holds {field_name} that are not a list of records")
            reader.evidence_digest(body, data["record"])
            out.append(held)
    except records.RecordError as exc:
        raise RunError(str(exc)) from exc
    if not found:
        raise RunError(f"no records of finished calls for run {run_id!r} in the audit chain for {engagement!r}; check the run id with knight audit attempts")
    return out


def pages(engagement: str, run_id: str) -> list[dict[str, Any]]:
    """Every page a run's finished crawls recorded, one per target and path, latest first wins."""
    merged: dict[tuple[Any, ...], dict[str, Any]] = {}
    for held in _vouched_lists(engagement, run_id, "pages"):
        for page in held:
            merged[(page["target"], page["path"])] = page
    return [merged[k] for k in sorted(merged)]


def assets(engagement: str, run_id: str) -> list[dict[str, Any]]:
    """The asset inventory for a run: every parsed record from its finished calls, merged per port as the graph merges them."""
    merged: dict[tuple[Any, ...], dict[str, Any]] = {}
    for held in _vouched_lists(engagement, run_id, "assets"):
        for asset in held:
            key = (asset["address"], asset["protocol"], asset["port"])
            old = merged.get(key, {})
            merged[key] = parse.merge_port(old, asset, sorted(set(old) | set(asset)))
    return [merged[k] for k in sorted(merged, key=lambda k: (k[0], k[1], k[2]))]
