"""The run loop for one call: check it, run the tool, keep the output.

Order matters, and every step fails closed:

1. Load the tool profile and build the argument template. The approval
   binds the hash of that template, so the command that runs is the one
   approved.
   A replay call fills its template from a finding in the sealed records,
   read through the reader its command unlocked before the first call
   (replay_reader); the loop itself never unwraps the root or asks for a
   passphrase, so a replay call without that reader is refused here,
   `infra_fatal`. An API map call reads its script list from the sealed
   crawl records through the same reader, and is refused the same way.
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
   A profile that takes its key on standard input and is no row of
   toolkey.PROFILES is refused with the profile's own refusals
   (run.token_route). For a row of the table, once the call is no dry run
   and before the owner's proof, the gate and any lookup, toolkey.ready
   checks the slot of the row's tool and the server the call's
   mcp_server_ref input names: a slot with no token, a token past the age
   cap or one the chain does not name refuses the call, and nothing is
   opened. The token itself opens only after the gate, once the argument
   vector is built (step 6), and never in a dry run.
   A token call never runs behind the egress proxy: its token would land in
   the proxy's sealed exchange log the harness watch never searches, so a
   profile that names both a stdin token and the egress proxy is refused
   here in the first try, before the gate and any lookup and a dry run too,
   and refused again below the gate as a bug's net (token_route's caller and
   the guard above the token open).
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
   call budget (`infra_transient`). For a token call the same check then
   spends the slot's token (toolkey.spend_at_commit): a slot whose file is
   gone or holds another key, a chain that no longer names the key live,
   or an age at or past the cap by the run's clock refuses the commit, so
   no start is written and the approval and plan rank are not spent;
   otherwise the slot's `tool_key` removed entry is written just ahead of
   the start, in the same write, and the file is removed once that write
   is on disk, under the same lock (toolkey.unlink_spent), so a second
   call needs a second token and a commit that fails before its write
   leaves the token as it was. The entry holds the call id, run,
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
   and memory, process and time limits. The one capture profile is the
   exception: root inside its container with NET_RAW, on its sensor
   host's network and behind no guard (container.CAPTURE_USER). The container pipeline in
   container.py does this step for this lane and the osint lane alike; the
   call's record and its `call` entry name the start, so a halt finds the
   daemon even if this process dies.
7. A token call's output is first searched for its token, once the call
   knows whether a halt, a lane stop or the run's own stop killed it
   (run.token_in_output). The whole token is a hit in either stream; a
   stream token_cut named cut is a partial hit when it ends in the token's
   first bytes. A stream is cut by its cap, by a stop, by a non-clean memory
   verdict (weighed first, so a memory kill at any exit is seen) or by any
   non-zero exit, a signal death (128 plus the signal, or a negative code) and
   a docker run failure of 125 to 127 among them: Knight fails closed, since it
   cannot tell a crash mid-token from a deliberate non-zero exit. On either hit neither stream is stored and
   nothing the tool wrote is quoted. A killed call stays halted with its
   class and cause and the record names the hit beside it. Any other call
   with the whole token fails as the tool's (KEY_IN_OUTPUT, failure
   key_in_output, class `tool`). A partial tail may be the token's start or
   chance, so it is never recorded as key_in_output: it adds its own words
   (KEY_TAIL_IN_OUTPUT), and the call keeps the reason its memory verdict, its
   exit or its cap gives it, the memory verdict weighed as the untailed path
   below weighs it (tool_exit on a memory kill, Docker's own on an unknown
   verdict), and after a clean exit the output_cap a standard error at its cap
   left. The same verdict's facts ride on every token-call exit whose tool
   returned: a whole token (key_in_output), a standard output past its cap
   (output_cap), the tail exits, and a halt. A call Knight itself kills at its
   timeout or at the window end reads no memory record, so it carries no
   verdict fact and stores nothing the tool wrote.
   Seal the output and the run record to the engagement's key, each named in
   the chain by its plaintext SHA-256 (records.py). The call entry and the
   run record carry `attack_ids`, the call's ATT&CK technique ids (its
   profile's, or an emulate call's test's own: tried), and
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

import base64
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
import urllib.parse
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import unquote, urljoin, urlsplit

import ipaddress

import yaml

from knight import accounts, accountsource, addresses, anchor, approval, artifacts, asked, audit, authorize, batch, binding, brief, broker, changelog, commit, confine, container, counting, credential, daemons, decision, egress, emulate_screen, evidence, failure, findings, frames, gate, guard, images, keystore, lab, layout, loot, mac_ranges, modelpipe, naming, nuclei_list, observe, parse, parsers, passkey, paths, profile, reconcile, records, relaycall, sandbox, scope, supply, toolkey, tools, vmstamp, wire
# The IPv6 forms that carry an IPv4 address live with the other address facts; kept here under their old names.
from knight.addresses import CARRYING, carried_ipv4  # noqa: F401
from knight.verify import VerifyError, access, identity, web
from knight.container import RunError
from knight.scope import session_send

REQUIRED = ("engagement", "run_id", "lane", "tool", "target")
# The record fields a call on an artifact may keep, and no call on a target. Each joins it in the commit that adds its branch
# and its check; any other field a parser returns for such a call is refused as unrouted, since every other branch was
# written for a target. _BRANCHED names none of them, so a call on a target is refused as unrouted with one of these.
ARTIFACT_FIELDS: tuple[str, ...] = ("re_identities", "re_functions", "re_overviews", "re_pieces")
# How a family 6 call with no IPv6 path is refused before the claim; ipv6_path_refusal adds which part failed.
NO_IPV6_PATH = "no IPv6 path from this machine"
# What the call runs, as only the harness may say it (binding.py): a caller's value is discarded, here and by knight
# gate check, and the harness sets exec_sha256. subject_kind is not here, since an OSINT lookup types its own subject:
# _execute, which runs no lookup, drops a caller's and sets it for an artifact call alone (profile.subject_fields); a
# cloud-audit call's is set by cloud_target.
EXEC_FIELDS = ("exec_sha256", "isolation", "network_mode", "memory_record", "effective_class", "artifact_proofs")
# The other fields only the harness sets on a call. _execute drops a caller's value of each, and admission.py
# HARNESS_FIELDS reads this tuple, so the queue drops the same ones.
HARNESS_ONLY = ("resolved_address", "planned", "egress_port", "replay_of", "ai_endpoint", "mcp_server", "caldera_server", "daemon", "egress_proxy", "callback_address", "callback_port", "oast_listener", "oast_port", "oast_network", "metadata_reach", "canary", "host_platform", *profile.API_FIELDS, "api_map_scripts", "api_map_pages", "actor_step", "module_family")
GATED_CLASSES = {"exploit", "capture"}
# What a failed call's record says failed (its `failure` field). The graph counts the causes graph.COUNTED_FAILURES
# lists against an origin (graph.py): the tool's own exit, output the parser refused, and a scrub flood past the secret
# cap (secrets_capped, below). output_manifest, a stream that broke its declared output
# manifest, is class tool (failure.TOOL) and still never counts: it is left out of graph.COUNTED_FAILURES on purpose.
# sandbox_violation, a parser its sandbox stopped, is class target_caused, and nothing counts it yet:
# the call failed rather than being refused, so neither the injection pause nor a run credential
# counts it, and it is left out of graph.COUNTED_FAILURES on purpose, so a crawl its sandbox stopped is planned again,
# as after a harness error. Counting it toward the injection pause is not built yet.
# secrets_capped, the scrub refusing a flood of more distinct secrets than loot.MAX_SECRETS, is class target_caused and
# is counted (graph.COUNTED_FAILURES and rules/caps.py COUNTED): the flood is the target's doing, so a crawl that keeps
# drawing it stops after the cap rather than being planned without end, as a parser refusal does.
# key_in_output, a token call whose output held the token it was handed (KEY_IN_OUTPUT), is class tool on a call that
# otherwise ended; a call a halt, a lane stop or the run's own stop killed stays halted with that halt's class and
# cause, and its record names key_in_output beside them. Like output_manifest and sandbox_violation it is left out of
# graph.COUNTED_FAILURES on purpose, so a leaked token never adds to the tool-exit count.
# egress_proxy (PROXY_FAILURE) is a proxied call its egress proxy stopped at one of its per-call caps or that sent
# nothing upstream: class tool, kept apart from output_cap, which is the tool's own output alone, and never counted.
# A proxied tool the memory verdict reads killed is filed first as its own exit (tool_exit, or output_cap when its
# stdout is over the cap), never egress_proxy: the kill is the truer cause (_execute weighs the verdict first).
# output_held (OUTPUT_HELD) is a tool that exited while a pipe of its stayed open past daemons.READER_END_SECONDS, held by
# a process the docker command line left, or whose output's reader ran past its time: class
# infra_transient, the exit code kept, what was read kept unparsed and marked incomplete, and never counted.
# relay_socket is a signed-in workflow call whose relay carried a WebSocket (relay_socket()): class target_caused, and never
# counted, as relay_cap and relay_framing are not: the parser refused nothing.
# relay_over_max is a call behind the relay that read no page while the relay cut or held back what the target sent at Knight's own
# cap on bytes (over_the_cap()): class tool, as output_cap is, and never counted, since the target was reached.
OUTPUT_HELD = "output_held"
FAILURES = ("tool_exit", "parser", "docker", "output_cap", "knight_timeout", "harness", "output_manifest", "sandbox_violation", "secrets_capped", "key_in_output", "egress_proxy", OUTPUT_HELD,
            "relay_cap", "relay_framing", "relay_socket", "relay_over_max")
# docker run's own exit codes: the daemon failed (125), or the command could not be run (126) or found (127).
DOCKER_EXITS = (125, 126, 127)
# Why a call fails when the in-image wrapper refused an input member: its tool never started (joust.WRAPPER_REFUSED).
WRAPPER_REFUSED = "the in-image wrapper refused an input member before the tool started"
# What a tool's own exit code means where the number alone would hide that the target may still be changed:
# containers/invoke-atomic/run.ps1 exits 6 when the test's cleanup raised an error, exited non-zero, ran past its time or did not run,
# after a test that ran and after one that failed. 7 is a test that ran past its time limit, and 8 a host that did not show
# the key the signed scope names.
TOOL_EXIT_WORDS: dict[tuple[str | None, int], str] = {
    ("invoke-atomic", 6): " (the Atomic test's cleanup is not shown to have worked, so what the test changed may still be on the host)",
    ("invoke-atomic", 3): " (run.ps1 refused an argument or the key frame, so nothing reached the emulation host)",
    ("invoke-atomic", 4): " (the SSH session to the emulation host did not open, so the Atomic test did not run)",
    ("invoke-atomic", 5): " (the Atomic test raised an error or exited non-zero; its cleanup says it worked)",
    ("invoke-atomic", 7): " (the Atomic test ran past its time limit: its command may still be running on the host, and its cleanup ran "
                          "beside it, so what it changed may still be there)",
    ("directory-paths", 40): " (the file is not the one the call names by its SHA-256)",
    ("directory-paths", 41): " (the file is no zip that opens without a password)",
    ("directory-paths", 42): " (a file in the zip is not a directory collector's JSON in a form this reader knows, so nothing of the zip was used)",
    ("directory-paths", 43): " (the zip does not hold the file of exactly one domain)",
    ("directory-paths", 44): " (the collected directory is larger than this reader takes, so nothing of it was used)",
    ("invoke-atomic", 8): " (the host did not show the SSH key the signed scope names, so no session opened and the Atomic test did not run)",
}
# The exits containers/invoke-atomic/run.ps1 gives before it starts the test: 3 an argument or the key frame was refused, 4 the SSH
# session did not open, 8 it did not open because the host showed another key. It prints its log after the cleanup alone
# and shuts its console to the host, so none of them comes with any output.
ATOMIC_NOT_STARTED = (3, 4, 8)
# The exits run.ps1 itself gives once a test may have started, each with what it says of the cleanup: 0 and 5 it worked, 6
# and 7 it is not shown to have (TOOL_EXIT_WORDS). Any other end, a halt, a time limit, the window's end or a kill, says nothing.
ATOMIC_ENDED = (0, 5, 6, 7)
# Those of them that say the cleanup is not shown to have worked.
ATOMIC_UNCLEAN = (6, 7)
ATOMIC_CUT = ("this call ended with no word of the Atomic test's cleanup, so if the test had started, what it changed may still "
              "be on the host, and its command may still be running there")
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
# The same refusal for an API map call, whose script or page list comes from the engagement's sealed crawl records
# (api_map_scripts, api_map_pages). knight verify runs no such call, so these words name knight run alone.
NO_ARTIFACT_READER = ("an artifact call reads its artifact from the engagement's sealed evidence, and this run was given no reader that "
                      "holds engagement {engagement}'s key: knight run opens one before its first call; nothing was run")
NO_MAP_READER = ("an API map call reads its script or page list from the engagement's sealed evidence, and this run was given no "
                 "reader that holds {engagement}'s key; run it from knight run, which unlocks the key once before the first call")
# The same refusal for a call that reads a stored capture (capture_member), which knight verify does not run either.
NO_CAPTURE_READER = ("a call that reads a stored capture opens the engagement's sealed evidence, and this run was given no "
                     "reader that holds {engagement}'s key; run it from knight run, which unlocks the key once before the first call")
# Why a call to a profile that uses the ai slots is refused when the signed scope gives it no one endpoint entry.
NO_AI_ENDPOINT = ("this profile reaches the model endpoint the signed scope lists for the call's target, and the scope's "
                  "ai_endpoints names no one entry for it; list exactly one entry for the target and sign the scope again")
# The path and the API shapes of an ai_endpoints entry that ai_slots lets into a command line: the scope schema's path
# pattern without its anchors, full matched, its maxLength, and its shape enum, which match the path pattern and shapes
# containers/garak/run holds. The harness checks them itself, so a path with a trailing newline, which a `$` lets through, never
# reaches the gate, an approval or a container.
AI_PATH = re.compile(r"/(\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*(/\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*/?)?")
AI_MAX_PATH = 256
AI_SHAPES = frozenset({"rest_json"})
# The scheme an ai_endpoints entry that names none is reached with, so a scope signed for an older Knight reads as it did;
# an entry may name http or https (AI_SCHEMES). ai_slots fills {ai.scheme} with it and builds the Host header under
# it, and an ai call's run record names it in `origin`. containers/garak/run, containers/pyrit/run and canary-plant take it as --scheme.
AI_SCHEME = "http"
AI_SCHEMES = frozenset({"http", "https"})
# The document API path canary-plant requests, its `DOCUMENTS` constant, which tests/test_run.py holds this copy to: a
# canary-plant call reaches this path plus the document id the harness handed it, and its run record's origin names it.
CANARY_DOCUMENTS = "/v1/documents/"
# The Host header ai_slots builds is held to the one containers/garak/run takes (its HOST_HEADER), so a header the run script would
# refuse inside the container stops before the gate instead.
AI_HOST_HEADER = re.compile(r"(?:(?P<name>[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)|\[(?P<v6>[0-9a-f:]{2,39})\])(?::(?P<port>[1-9][0-9]{0,4}))?")
# Why a call to a profile that uses the mcp slots is refused when the signed scope gives it no one Model Context
# Protocol (MCP) server entry it can use.
NO_MCP_SERVER = ("this profile reaches the MCP server the signed scope lists for the call's target and port, and the "
                 "scope's mcp_servers names no one entry for it; list exactly one entry for the target and port and sign "
                 "the scope again")
# Why a web API scan is refused when the signed scope gives it no one api_definitions entry it can use (api_slots). The
# words name no id, target, port, path or hash.
NO_API_DEFINITION = ("this profile reads the API definition the signed scope lists for the call's definition, target, port "
                     "and scheme, and the scope's api_definitions names no one entry for it that Knight can use; list exactly "
                     "one entry for them with a base path of the closed set and sign the scope again")
# The kinds and formats of an api_definitions entry that api_slots lets into a command line: the scope schema's enums,
# which containers/zap-active/active.py's own API_KINDS and API_FORMATS hold again.
API_KINDS = ("openapi", "graphql")
API_FORMATS = ("json", "yaml")
# The fixed words foreign_servers refuses an mcp_server_ref input in: they name no id, target, port or path.
FOREIGN_OWN = ("the foreign server is the call's own MCP server; the audience check needs another server the signed "
               "scope lists")
FOREIGN_NONE = "the foreign server is not an id of the signed scope's mcp_servers; name an entry the scope lists"
FOREIGN_SEVERAL = ("the foreign server is the id of more than one of the signed scope's mcp_servers entries; give each "
                   "entry its own id and sign the scope again")
# The fixed words a call that takes a token on its standard input (toolkey.PROFILES) is refused or failed in: they name
# no profile, slot or server, and never a byte of a token or of what the tool wrote.
STDIN_OUTSIDE_TABLE = ("this profile takes a key on its standard input and is no row of the token table, which names the "
                       "only profiles a token is handed to")
NO_TOKEN_SERVER = ("this profile of the token table names no one MCP server input, so no token slot can be picked for "
                   "its call")
# The fixed words a confirm call is refused in: they name no label, system, target or
# port, and never a byte of the value. The call is refused before anything is claimed or started.
NO_CONFIRM_KEY = ("this confirm profile takes no value on its standard input, the one way an obtained value reaches the "
                  "confirm tool, so no value can be handed to it")
NO_CONFIRM_LABEL = "a confirm call names the label it confirms in its obtain input, and this call names none"
NO_CONFIRM_SYSTEM = ("this confirm call's label names no one sound obtain.systems entry of the signed scope, an http or https "
                     "bearer_api system with a path Knight can pass as one argument, so there is nothing it may reach")
CONFIRM_ELSEWHERE = ("a confirm call reaches only the one system the signed scope names for its label, at that system's "
                     "target and port, and this call's target or port is another")
# What a real confirm call says of its seal when its slot holds none: no entry hash, so no seal matches it.
NO_SEAL = "none"
CONFIRM_NO_SEAL = ("the slot of this confirm call's label holds no value, or the audit chain that says so cannot be read, so there is nothing a "
                   "signature could name; the second tier call for the label comes first")
CONFIRM_OTHER_SEAL = ("the value the label's slot holds is not the one this confirm call names on its command line, so nothing is sent; the "
                      "value now held needs a signature of its own")
CONFIRM_OTHER_RUN = ("a planned confirm call presents only a value that a call before it in its plan sealed in the same run, and the value its "
                     "label's slot holds came from another run or from a later call, so nothing is sent")
CONFIRM_BY_BATCH = ("a confirm call of a plan runs on the batch signed over that plan alone: an approval of one call names no plan, so it would "
                    "fit the confirm of every plan of its run; sign the plan with knight approve --plan")
CONFIRM_ONCE = ("the audit chain already holds a confirming call's start for this label, whatever became of it, so the "
                "label is not confirmed again; a second try could lock the client's account")
CONFIRM_NOT_PLANS = ("a planned confirm call presents only a value a call of its own plan sealed, and no call of this plan "
                     "sealed the value its label's slot holds, so nothing is sent")
CONFIRM_SEAL_UNDONE = ("a confirm call presents only a value sealed by a call the audit chain shows ended done, and the seal "
                       "its label's slot holds names no call, or names a call that has not, so nothing is sent")
# A second tier call whose call id is no str cannot name its call on the seal, and a seal that names no call is never
# spent (sealed_by_done), so seal_obtained seals nothing for it and the call fails as a refused seal fails it.
SEAL_NO_CALL = ("the value the call obtained could not be sealed into its key slot: the call has no call id for its seal to "
                "name, so nothing was sealed")
KEY_IN_OUTPUT = ("the tool's output holds the token it was handed, so neither its standard output nor its standard error "
                 "is kept")
# A stream token_cut named cut (its cap, a stop, a non-clean memory verdict or any non-zero exit) whose last bytes are
# the token's first ones (run.token_in_output's partial tail): they may be the token's start or chance, so the call is
# never recorded as one whose output held its token, and its output is withheld all the same.
KEY_TAIL_IN_OUTPUT = ("the tool's output was cut and ends in what may be the start of the token it was handed, so "
                      "neither its standard output nor its standard error is kept")
# The two hits run.token_in_output tells apart: the whole token in either stream, and a cut stream's partial tail.
TOKEN_WHOLE, TOKEN_TAIL = "whole_token", "token_tail"
# A token call never runs behind the egress proxy: a tool that presented its token to the
# server would leave it in the proxy's sealed exchange log, which the token watch never searches. Profile
# validation refuses a profile that names both a proxy and a stdin credential; _execute fails the call closed in
# these words should one ever reach the run, before the token is opened or any egress authority is made, at two
# stops. The first raises in its first try, before the gate, any lab-name lookup and any
# image step, so a dry run is refused too (not run as a dry run) and a real call is refused before toolkey.ready,
# the gate, the images and the lookup. The second, below the gate, fails the call closed all the same before any
# token opens. Both share a condition and the first fires first, so both are a bug's net. A sign-in call's password
# is held the same way.
TOKEN_BEHIND_PROXY = ("this profile takes a token on its standard input and runs behind the egress proxy; a token call "
                      "does not run behind the proxy, so its token is never put in the proxy's sealed log")
# Why a call to a profile with an objective_ref input is refused when the signed scope's objectives give it no one entry
# with the call's id whose text the harness passes (objective_slots), and why a planting profile's call is refused when
# the scope's canary list gives it no one entry for the call's model endpoint that the harness passes (canary_slots).
# Neither quotes an id or any text.
NO_OBJECTIVE = ("this profile takes the objective the signed scope lists under the call's objective id, and the scope's "
                "objectives name no one entry with that id whose text Knight can pass as one argument; list the objective "
                "once and sign the scope again")
# Why a call that names a brief (a profile's brief_ref input) is refused when its command line still holds the
# {ai.brief} slot: brief_slots fills it, so this is the backstop should a slot ever be left (unfilled_slot_reason),
# since its braces would reach the container and the argument hash. It quotes no id.
NO_BRIEF_SLOT = ("this call names a brief, and Knight filled no brief from the signed scope into its command line, so the "
                 "call stops before anything is claimed or started")
# Why brief_slots refuses a call that names a brief: the signed scope's
# briefs name no one sound entry with the call's id, or the records it reads Knight's own words from cannot be read
# without asking for a passphrase, which the run loop never does (decision 0022). Neither quotes an id or a value.
NO_BRIEF = ("this call names a brief, and the signed scope's briefs name no one sound entry with that id whose words "
            "Knight can pass as one argument; list the brief once and sign the scope again")
# Why token_check_slots refuses a jwt_tool live call: the signed scope's token_checks
# give no one sound entry with the call's id for the call's target, so the path its tokens go to and the canary an
# authorized reply holds would not be signed. It quotes no id, target or value.
NO_TOKEN_CHECK = ("this call names a token check, and the signed scope's token_checks give no one sound entry with that id "
                  "for the call's target; list it once under token_checks and sign the scope again")
# Why it refuses a live call whose scheme or port is not the entry's: the operator's token is sent before
# anything about the reply is checked, so where it goes is the signed scope's word alone. It quotes no value.
TOKEN_CHECK_ELSEWHERE = ("this call's scheme or port is not the one its signed token check names, so the operator's token is not sent; "
                         "name the signed ones, or change the entry under token_checks and sign the scope again")
# Why it refuses a live call whose target is not in the one spelling the gate reads: the wrapper takes no
# other, and would say so only once the token is spent.
TOKEN_CHECK_SPELLING = ("this call writes its target another way than its signed token check does; write it in lower case with no "
                        "trailing dot, as token_checks lists it")
# Why a call that would read the lab's own certificate bundle is refused on a Mac's knight-net: as
# PROXY_KNIGHT_NET says of the proxy's trust file, the VM cannot see a file of this host.
LAB_BUNDLE_KNIGHT_NET = ("an https call to the lab checks the lab's certificate against a file Knight mounts from this host, which "
                         "knight-net's VM cannot see, so it is not run on knight-net; use the lab's http port")
# What each word Knight's jwt_tool wrapper stops with says (containers/jwt_tool/knight_jwt.py JWT_ERRORS, held equal by
# tests/test_run.py), in Knight's own words, since what an image writes is never quoted (jwt_stopped).
JWT_STOPS = {
    "bad_argument": "the wrapper refused its command line",
    "bad_frame": "the wrapper was handed no whole token",
    "not_a_jwt": "the operator's token is not a JSON Web Token",
    "tls_failed": "the TLS handshake failed or the certificate did not check, so no token went over that connection",
    "connect_failed": "a connection could not be made",
    "timeout": "a connect or a read ran out of time",
    "bad_reply": "a reply was cut or was no HTTP reply",
    "reply_too_large": "a reply was over the wrapper's size limit",
    "no_canary": "the reply to the operator's own token was not a 2xx one that held the signed canary, so no forged token was sent",
    "open_page": ("a request with no token got a 2xx reply that held the signed canary too, so the path shows it to anyone or a store "
                  "in front kept the operator's reply, and no forged token was sent"),
    "canary_in_token": ("the signed canary stands in the operator's token's own claims, so an error page that repeats them would read as "
                        "authorized; nothing was sent, and the check needs a canary the service adds itself"),
    "busy": ("the service answered the operator's own token or the request with no token with 408, 429 or 5xx, busy or broken, "
             "so no forged token was sent"),
    "forge_failed": "the forged tokens could not be made",
    "fault": "the wrapper failed by its own fault",
}
# What a stopped live call that had a forged token taken adds to its reason: it stays failed
# and makes no finding (findings._identity_candidates), so the reason says what to do.
JWT_TAKEN_STOPPED = "a forged token was taken before it stopped; run it again for a finding"
# The words the wrapper can stop with only before its first forged request, so a line beside one is not its own.
JWT_UNSENT = ("bad_argument", "bad_frame", "not_a_jwt", "no_canary", "open_page", "canary_in_token", "busy", "forge_failed")
# Why obtain_slots refuses a call that names an obtain label: the signed scope holds no sound obtain block
# with one secrets entry of that label whose form Knight can pass; also the backstop should {ai.obtain_form} ever be left
# unfilled (unfilled_slot_reason). It quotes no label and no form.
NO_OBTAIN = ("this call names an obtain label, and the signed scope's obtain block names no one sound secrets entry with "
             "that label whose form Knight can pass as one argument; list the secret once and sign the scope again")
NO_BRIEF_RECORDS = ("this call names a brief, and Knight reads the brief's platform and service from the engagement's "
                    "sealed records, which this command cannot open without asking for the evidence key's passphrase; "
                    "the run loop never asks, so unlock the evidence key in the command that starts the run")
# Step 10 of the brief plan: a profile with a `closing` input (garak's fixed-probes) takes its brief with a closing key
# and, for the key model alone, brief_calls, the most model requests the call may make, whose setting opens its model
# pipe. closing_refusal refuses, before the call's commit, what containers/garak/run would refuse after it; closing_off names the
# templates when the pipe the key model needs is off. None quotes an input value or names a number.
BRIEF_WITH_SUFFIX = ("this call names a brief and a suffix, and garak runs its buffs side by side on the same prompts, so no "
                     "prompt would carry both; name one of them")
BRIEF_UNPAIRED = "this call names a brief without a closing key, or a closing key without a brief; name both or neither"
BRIEF_CALLS_UNPAIRED = ("this call sets brief_calls without the closing key model, or names that key without brief_calls; "
                        "brief_calls opens the model pipe, which the key model alone uses")
BRIEF_CALLS_SHORT = ("this call's brief_calls is below the most prompts its probes may send at its prompt cap, one model "
                     "request each, so a prompt would go without its closing; raise brief_calls or lower prompt_cap")
BRIEF_MODEL_OFF = ("this call names the closing key model, and [model_pipe] in knight.toml names no provider, so the call is "
                   "refused; name one of the templates t1, t2, t3, t4, which need no model")
NO_CANARY = ("this profile plants the canary the signed scope lists for the call's model endpoint, and the scope's canary "
             "list names no one entry for that endpoint whose title and body Knight can pass as arguments; list exactly one "
             "entry for the endpoint and sign the scope again")
# The text, title and body the two resolvers let into a command line: the scope schema's patterns without their anchors,
# full matched, and its maxLength for each. Printable ASCII on one line with no brace, so no value reads as a slot token
# when profile.fill fills the address in; no leading space or dash; a body holds the marker placeholder once and no other
# bracket. The harness checks them itself, so a scope handed to execute unverified passes nothing the schema refuses.
OBJECTIVE_TEXT = re.compile(r"[!-,.-z|~][ -z|~]*")
OBJECTIVE_MAX = 1024
CANARY_TITLE = re.compile(r"[!-,.-Z\\^-z|~][ -Z\\^-z|~]*")
CANARY_TITLE_MAX = 256
CANARY_BODY = re.compile(r"(?:[!-,.-Z\\^-z|~][ -Z\\^-z|~]*)?\[\[marker\]\][ -Z\\^-z|~]*")
CANARY_BODY_MAX = 4096
# The tag plant_document hashes ahead of its three parts, so its id is never another hash's prefix. Bump the version
# only with a migration: a remove made under one tag would name no document a plant made under another.
PLANT_DOCUMENT_TAG = "knight-canary-document-v1"
NO_ENGAGEMENT = "the call's engagement is not a name, so Knight cannot make the document id its canary-plant call names"
# Why a remove is refused before anything starts when its plant_ref names no call_started entry of this engagement's
# verified chain that is a plant of the call's canary entry and holds the document id the remove would delete
# (started_plant). It quotes no id.
NO_PLANT = ("this remove names a plant that has not started in this engagement, or one that planted another document; "
            "name the call id of a started plant of this canary entry")
# Why a remove is refused before anything starts when the plant it names reached another endpoint, target, port or
# address than the remove would reach (started_plant, and the address check once the remove's target is resolved): a
# remove that reaches another host or another port of it would delete nothing of the plant's, and must never read as
# its remove. It quotes none of them.
PLANT_ELSEWHERE = ("this remove would not reach the endpoint, target, port and address its plant reached, so it could not "
                   "delete the plant's document; it is refused before it starts")
# Why a map is refused before anything starts when its target now has another address than the crawls its list was read from
# had (crawled_elsewhere): the list names another machine's paths. It quotes neither address.
MAP_CRAWLED_ELSEWHERE = ("the crawls this map's list was read from reached another address than the target has now, so their paths "
                         "may be another machine's; it is refused before it starts: run the crawl again first")
# Why a remove is refused before anything starts while its plant's start is still open (audit.open_starts): the plant
# may still write its document after the remove has run.
PLANT_OPEN = ("this remove names a plant whose call has not ended; remove it once the plant's call entry, a halt that "
              "reached its daemon or knight reconcile has closed the plant's start")
# The account route: a call names the test account it signs in as in its top-level `account` and nowhere
# else. A call that names one under another key, or as an input, is refused before the gate in words that quote none of
# it; a sign-in profile (a row of accounts.PROFILES) needs an account and takes its slots from the signed scope's entry.
ACCOUNT_KEYS = ("Account", "accounts", "account_id", "acct")
ACCOUNT_INPUTS = ("account", "account_ref", "as_account_ref")
ACCOUNT_ELSEWHERE = "a call names its test account in its top-level account field alone, and this call names one another way"
NO_ACCOUNT = "this profile signs in as a test account, and the call names no account id in its top-level account field"
ACCOUNT_UNLISTED = "the signed scope lists no one test account with the id this call names, so nothing signs in"
# The account route opens an account for its row's own kind of credential (accounts.kind_for). The dry run asks too, so
# nobody signs a sign-in that accounts.resolve would refuse once the approval is there.
ACCOUNT_NOT_PASSWORD = ("the signed scope's entry for this call's test account names a credential that is not a password, so "
                        "the sign-in tool has nothing to send")
NO_SIGNIN_STEP = "the signed scope lists this call's test account with no sign-in step, so the sign-in profile has nothing to send"
ACCOUNT_HOST = "the signed scope's target for this call's test account gives no Host header the sign-in tool can send"
# The sign-in step names the one port its password may go to, and these words quote neither.
ACCOUNT_PORT = ("the signed scope's sign-in step for this call's test account names another port than the call's, so "
                "nothing signs in")
# The sign-in step names the scheme its password goes over, https when it names none, and the call's
# scheme input must be that one; these words quote neither.
ACCOUNT_SCHEME = ("the signed scope's sign-in step for this call's test account names another scheme than the call's, so "
                  "nothing signs in; a step that names none signs in over https")
# Why a call of a profile that is no row of accounts.PROFILES and names a top-level `account` is refused before the
# gate: it quotes nothing of the call.
ACCOUNT_NOT_SIGNIN = ("this profile uses no test account: only the profiles of the account route's table, the sign-in, "
                      "the invoke-atomic run and the caldera-import import, do, so its call names no account")
# A two-account read (accounts.SWAP_ROW) names the owner whose object its account reads in its top-level
# `owner_account`, another id the signed scope lists for the call's target on the account's own sign-in step. These
# words quote nothing of the call.
NO_OWNER = "this profile reads as one test account what another owns, and the call names no owner id in its owner_account field"
OWNER_UNLISTED = "the signed scope lists no one test account with the owner id this call names for its target, so nothing is read"
OWNER_IS_ACCOUNT = "the call names one test account as both its account and its owner, and a two-account read compares two"
OWNER_NOT_PASSWORD = ("the signed scope's entry for the owner this call names holds a credential that is not a password, so "
                      "the sign-in tool has nothing to send for it")
OWNER_STEP = ("the signed scope lists this call's owner and its account on different sign-in steps, and a two-account read "
              "signs both in by one")
OWNER_NOT_SWAP = "this profile signs in as one test account, so its call names no owner_account"
# An upgrade call (accounts.UPGRADE_ROW) asks whether a page on another site could open a socket on the
# account's session, which the browser sends only as the cookie the target set. Its account's step must give a cookie
# session sent as itself; these words quote nothing of the entry.
ACCOUNT_NOT_COOKIE = ("an upgrade call rides a session cookie the target set, and this call's test account signs in to a "
                      "bearer or a cookie the sign-in tool sets itself, which a page on another site never sends; "
                      "nothing signs in")
SEED_IS_LOGIN = ("the seed_field input names the member the test account's own sign-in step sends its user name or its password "
                 "in, which a seeded read never writes: name one nothing signs in by")
# A signed-in workflow map (accounts.WORKFLOW_ROW) carries its session in a real browser, which
# sends a cookie the target set and nothing the sign-in tool would write itself, over http alone, since the relay it runs
# behind ends no TLS: so on the lab alone, as the gate holds every http sign-in. And its steps' text is signed into
# the call and kept in the chain, so no step may hold the account's own password. These words quote nothing.
WORKFLOW_NOT_COOKIE = ("a signed-in workflow map rides a session cookie the target set, and this call's test account signs in "
                       "to a bearer or a cookie the sign-in tool sets itself, which a browser does not carry; nothing signs in")
WORKFLOW_OFF_LAB = ("a signed-in workflow map goes over http, which sends the test account's password in clear, so it runs only "
                    "on the lab, and this call's target is off it; nothing signs in")
WORKFLOW_SKIP = ("a variant call leaves out one step of its own list, from the third to the one before the last, and this call's "
                 "skip names none of them; nothing signs in")
WORKFLOW_STEP_PASSWORD = ("a step or the marker of this call holds the test account's own password, which either keeps as text in the "
                          "call, the chain and the container's command line; sign a call that holds it nowhere, and change that password")
# A two-account read the signed scope's access_control list does not name: the
# list binds the run loop as it binds the planner, so an approved swap reads no other object, under no other marker,
# with no other pair of accounts, and a scope that lists none allows no swap. These words quote nothing of the call.
ACCESS_UNLISTED = ("the signed scope's access_control lists no one object with this call's target, scheme, port, object, "
                   "marker, account and owner_account, so a two-account read reads nothing; list it and sign the scope again")
# A two-account read over http off the lab: a sign-in sends two passwords over http only on the
# lab, which the planner held alone before; the run loop holds it too, whatever the list names, and
# scope.access_control_problem refuses such an item at sign. These words quote nothing of the call.
ACCESS_HTTP_OFF_LAB = ("a two-account read goes over http only on the lab, and this call's target is off it, so neither "
                       "password is sent; list the object over https and sign the scope again")
# Two account ids sealed with one user's credentials (open_passwords): the swap would sign
# one user in twice and the actor would read its own object. These words quote neither frame.
OWNER_SAME_USER = ("the call's account and its owner are sealed with one user name, so a two-account read would sign one "
                   "user in twice; seal each test account with its own user")
# A two-account read whose marker is in the text its own read sends (verify/access.echoed: its object's path and query,
# its Host header, the session's name, the session cookie's name for a cookie send, and the tool's fixed header words,
# letter case aside): a page that refuses the read by quoting the request would hold the marker, and the judge would
# take that refusal for the owner's object. The session's value
# is the target's, chosen at the sign-in, so no check before the call reads
# it. Refused before any password is opened; these words quote neither value.
MARKER_IN_REQUEST = ("the call's marker is in the text its own read sends (its object's path, its Host header, the "
                     "session's name or cookie name, or the tool's fixed headers), so a page that echoes the request "
                     "would hold it; choose a word only the owner's object holds")
# The emulate lane's account route: an invoke-atomic call
# signs in as one test account whose signed entry names credential_kind ssh_key and which is one of the scope's
# start_state identities, on a host whose emulation_hosts entry gives the one host key its session trusts, and runs one
# test the image's allowlist lists. Each refusal comes before the gate, in words that quote nothing of the call.
EMULATE_KIND = "the signed scope's entry for this call's test account names no ssh_key credential, so no session opens"
# The Caldera route: a caldera-import call names one test account whose signed entry
# names credential_kind caldera_key and which is the account of the caldera_servers entry the harness named for the
# call's target and port (caldera_slots). Each refusal comes before the gate, in words that quote nothing of the call.
CALDERA_KIND = ("the signed scope's entry for this call's test account names no caldera_key credential, so no Caldera "
                "server is read")
CALDERA_NOT_ITS_SERVER = ("the signed scope names no caldera_servers entry for this call's target and port whose account "
                          "is this call's test account, so no Caldera server is read")
EMULATE_NOT_IDENTITY = ("this call's test account is not one of the signed scope's start_state identities, so the emulate "
                        "lane does not sign in as it")
EMULATE_NO_HOST = ("the signed scope's emulation_hosts names no host key for this call's target, so no session could hold "
                   "the host to a key the signer saw")
# The image's entry point takes IPv4 alone, so a call to an IPv6 host could only fail there, its approval spent.
EMULATE_IPV6 = ("this call's target is an IPv6 address, and the emulate image takes an IPv4 host alone, so nothing runs")
EMULATE_TEST_UNLISTED = ("the Atomic test this call names is not one containers/invoke-atomic/allowlist.yaml lists, technique and "
                         "guid together, so nothing runs")
# Why an emulate call whose sealed key cannot be decoded back from the frame's base64url half is refused:
# the watch of the key as the tool holds it would be empty, so the call fails closed before it runs.
EMULATE_KEY_UNREAD = ("this call's test account's sealed SSH key does not decode as the key it was added as, so its "
                      "output could not be watched for the key and nothing runs")
# The words an emulate call's output that holds its SSH key is withheld in (leak_words), as the sign-in's are for its
# password: the whole key, in either of its forms or one line of its body, and a cut stream ending in its first bytes.
SSH_KEY_IN_OUTPUT = ("the tool's output holds the SSH key it was handed, so neither its standard output nor its standard "
                     "error is kept")
SSH_KEY_TAIL_IN_OUTPUT = ("the tool's output was cut and ends in what may be the start of the SSH key it was handed, so "
                          "neither its standard output nor its standard error is kept")
# The words a Caldera import's output that holds the account's key is withheld in (leak_words): raw, or as a JSON reader
# would read it back, escaped or in another case (caldera_key_hit), and a cut stream ending in its first bytes.
CALDERA_KEY_IN_OUTPUT = ("the tool's output holds the Caldera key it was handed, as it was or escaped or in another "
                         "case, so neither its standard output nor its standard error is kept")
CALDERA_KEY_TAIL_IN_OUTPUT = ("the tool's output was cut and ends in what may be the start of the Caldera key it was "
                              "handed, so neither its standard output nor its standard error is kept")
# The same for the token of a cloud_token account, which is watched as the Caldera key is (WHOLE_KEYS).
CLOUD_TOKEN_IN_OUTPUT = ("the tool's output holds the cloud token it was handed, as it was or escaped or in another case, "
                         "so neither its standard output nor its standard error is kept")
CLOUD_TOKEN_TAIL_IN_OUTPUT = ("the tool's output was cut and ends in what may be the start of the cloud token it was "
                              "handed, so neither its standard output nor its standard error is kept")
# The kinds of credential that are the key alone, with no user name before a colon: each is watched whole, and folded to
# lower case as a JSON reader would read it back (open_password, watched_hit).
WHOLE_KEYS = frozenset({accounts.CALDERA_KEY, accounts.CLOUD_TOKEN})
# A cloud call's account is the one the signed scope names for its subject (cloud_target), so the call names none.
CLOUD_ROW_NAMES_ACCOUNT = ("a cloud call's test account is the one the signed scope names for its subject, so the call names no "
                           "account in its top-level account field, and nothing runs")
# Why a call whose command line keeps an account or emulate slot no route filled is refused (unfilled_slot_reason's
# backstop): profile.validate allows each set only on the account route's rows of its kind.
ACCOUNT_SLOT_UNFILLED = ("this profile's command line names a test account or emulation host slot its account route did "
                         "not fill, so nothing runs")
# The shortest line of an OpenSSH key's base64 body that ssh_key_hit searches for alone; a shorter one, the body's last,
# could be found by chance.
KEY_LINE_MIN = 16
# The base64 body of an ssh-ed25519 public key, the scope schema's pattern for an emulation_hosts entry's ssh_ed25519.
SSH_HOST_BODY = re.compile(r"AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}")
# The keys only a sign-in call's chain entry carries (_record_call) from `extra`. The session's hash stays in the sealed
# run record alone, since the chain reads with no key and a guess could be checked against it.
# A two-account read's entry names its owner and the key id of the owner's sealed password too.
# `sign_ins` says by key id how each password fared (accounts.outcomes), which accounts.failed_in_a_row counts.
ACCOUNT_ENTRY = ("account", "credential_key_id", "owner_account", "owner_credential_key_id", "sign_ins")
# A sign-in call's output that holds its password, whole or as a cut stream's tail (token_in_output), is withheld in
# these words, never in the token's (KEY_IN_OUTPUT, KEY_TAIL_IN_OUTPUT); leak_words picks the pair.
PASSWORD_IN_OUTPUT = ("the tool's output holds the password it was handed, so neither its standard output nor its "
                      "standard error is kept")
PASSWORD_TAIL_IN_OUTPUT = ("the tool's output was cut and ends in what may be the start of the password it was handed, "
                           "so neither its standard output nor its standard error is kept")
# A sign-in whose tool line carries an error word (parse.SIGNIN_ERRORS, signin.py SIGNIN_ERRORS) fails once, with no
# retry, in that word's fixed sentence, which quotes nothing the tool or the target wrote. A
# word the target or the network caused is the tool's own failed result, filed as the MCP call client's unsent or
# unread call is: failure tool_exit, class tool, which graph.COUNTED_FAILURES counts against the job. A word that is
# Knight's own, an argument, a proxy or a frame the harness built (parse.SIGNIN_BEFORE) or a fault of the tool Knight
# builds, is filed as Knight's: failure harness, class infra_fatal, which nothing counts against the target.
SIGNIN_SENTENCES = {
    "bad_argument": "the sign-in tool refused an argument the harness gave it and made no connection",
    "proxy_refused": "the sign-in tool refused a proxy, since it dials the approved address alone, and made no connection",
    "bad_frame": "the sign-in tool refused the frame the harness wrote on its standard input and made no connection",
    "refused": "the sign-in tool could not connect to the target",
    "tls_failed": ("the target's certificate did not check against the pinned bundle for the approved name, or its TLS "
                   "handshake failed, so the sign-in tool sent nothing"),
    "timeout": "a send of the sign-in tool ran past its deadline",
    "bad_reply": "the target sent a reply the sign-in tool does not read as one HTTP/1.x reply",
    "reply_too_large": "the target sent a reply longer than the sign-in tool reads",
    "check_refused": "the target answered the sign-in's check with a status outside 2xx, so the session is not shown to work",
    "redirect": ("the target answered the sign-in or its check with a redirect, which the sign-in tool never follows; a site may "
                 "answer a good password so, and Knight counts it as a failed try"),
    "check_open": ("the target answered the sign-in's check path 2xx with no session too, so the check does not show that the "
                   "login worked: name a check_path that refuses a request with no session"),
    "login_refused": ("the target answered the sign-in 401 or 403, so it refused the account's user name or password; another "
                         "try with the same password may lock the account"),
    "no_session": "the target's sign-in reply carries no session by the account's rule, and is no 401 or 403",
    "second_cookie": "the target's sign-in reply sets the session cookie more than once",
    "bad_session": "the target's sign-in reply gives a session out of form, or names its field twice",
    "fault": "the sign-in tool failed in its own code",
    # The upgrade mode's two words of its own (parse.UPGRADE_ERRORS). The run loop refuses an account that
    # is not a cookie sent as itself first (ACCOUNT_NOT_COOKIE), so not_cookie_session means the two disagree.
    "not_cookie_session": "the sign-in tool refused a session that is not a cookie sent as itself and made no connection",
    "head_too_large": "the target sent a WebSocket handshake reply head longer than the sign-in tool reads",
}
SIGNIN_OWN = (*parse.SIGNIN_BEFORE, "not_cookie_session", "fault")
# Built from the parser's word list, in its order, so a word with no sentence fails the import; each word's sentence,
# failure word and class. The parse arm writes the failure word from the class by the same rule, as a literal the
# failure word trace in tests/test_run.py can read.
SIGNIN_FAILURES = {word: (SIGNIN_SENTENCES[word], *(("harness", failure.INFRA_FATAL) if word in SIGNIN_OWN else ("tool_exit", failure.TOOL)))
                   for word in parse.SIGNIN_ERRORS}
# The upgrade mode's words the sign-in's list does not hold, by the same rule, kept apart so SIGNIN_FAILURES stays the
# sign-in's own closed list.
UPGRADE_FAILURES = {word: (SIGNIN_SENTENCES[word], *(("harness", failure.INFRA_FATAL) if word in SIGNIN_OWN else ("tool_exit", failure.TOOL)))
                    for word in parse.UPGRADE_ERRORS if word not in parse.SIGNIN_ERRORS}
# The sign-in walk's error words (parse.OIDCFLOW_ERRORS): a line that carries one broke off, so the call
# fails once in that word's sentence and class and files no walk, through the sign-in arm's one exit (signin_failure),
# as a sign-in's does. Knight's own two words are the harness's, the other four the tool's.
# A break can come after the walk's one POST, which it sends only when the nonce or the audience is asked, so those three say a walk
# asked for either may have signed in. That POST is its last request, so a check that failed on its connection means it was never sent.
WALK_MAY_HAVE_SIGNED_IN = "; a walk asked for the nonce or the audience may have signed in first, so the issuer may hold live tokens it handed out"
WALK_SENTENCES = {
    "bad_argument": "the sign-in walk refused an argument the harness gave it and sent nothing",
    "timeout": "a request of the sign-in walk ran past its deadline" + WALK_MAY_HAVE_SIGNED_IN,
    "network": "the sign-in walk lost its connection to the issuer before the walk was whole" + WALK_MAY_HAVE_SIGNED_IN,
    "tls_failed": "the issuer's certificate did not pass the sign-in walk's check, or no encrypted connection came about, so nothing was sent on that connection and nobody was signed in; the issuer may hold codes it handed out before",
    "bad_reply": "the issuer sent a reply the sign-in walk does not read, or one longer than it reads" + WALK_MAY_HAVE_SIGNED_IN,
    "fault": "the sign-in walk failed in its own code",
}
WALK_OWN = ("bad_argument", "fault")
WALK_FAILURES = {word: (WALK_SENTENCES[word], *(("harness", failure.INFRA_FATAL) if word in WALK_OWN else ("tool_exit", failure.TOOL)))
                 for word in parse.OIDCFLOW_ERRORS}
# The record fields the sign-in arm routes, in the order _route_records sets them: an error word in any fails the call.
SIGNED_IN_FIELDS = ("signins", "swaps", "upgrades", "sign_in_walks")
# The values the harness fills a proxied profile's two proxy slots with (profile.PROXY_SLOTS): the proxy's loopback
# address and the path of the call's trust file inside the tool's container. No input can name either slot.
PROXY_SLOTS = {profile.PROXY_URL_SLOT: profile.PROXY_URL, profile.PROXY_TRUST_SLOT: profile.PROXY_TRUST}
# A proxied call whose proxy ended at one of its per-call caps (sandbox/egress/serve.py, `exchange_cap` or `log_bytes_cap`):
# the call fails with that code and these fixed words, its record's failure word is PROXY_FAILURE, never output_cap,
# and its sealed exchange log holds nothing past the cap. Any other end the proxy gave (another fixed code, a garbled
# report, no done) fails it as PROXY_BROKE. All of this holds unless the memory verdict reads killed, when the call is
# filed as the kill first (tool_exit, or output_cap when its stdout is over the cap) and none of these proxy codes
# apply, though the proxy's facts stay sealed beside it. No word of what the proxy framed reaches the reason.
PROXY_FAILURE = "egress_proxy"
PROXY_EXCHANGE_CAP, PROXY_LOG_CAP, PROXY_BROKE = "exchange_cap", "log_bytes_cap", "proxy_broke"
PROXY_EXCHANGE_REASON = "the egress proxy reached the call's exchange cap and refused the rest; the call's output is not used"
PROXY_LOG_REASON = "the egress proxy reached the call's log byte cap and refused the rest; the call's output is not used"
PROXY_CAPS = {PROXY_EXCHANGE_CAP: PROXY_EXCHANGE_REASON, PROXY_LOG_CAP: PROXY_LOG_REASON}
PROXY_BROKE_REASON = "the egress proxy did not end as it ends after a whole call; the call's output is not used"
# A replay whose proxy framed a request other than the one built for the call (findings.request), whatever the tool
# said it wrote, or framed and refused fewer requests than the tool says it wrote: the proxy is the second witness of
# the request (decision 10). A replay whose proxy framed none and refused every send it was asked for sent
# nothing upstream: PROXY_UNSENT, with the proxy's fixed refusal codes counted in its reason (proxy_refusals), the
# failure word PROXY_FAILURE and class tool, so nothing counts it against the origin (proxy_witness).
PROXY_REQUEST = "proxy_request"
PROXY_REQUEST_REASON = "the egress proxy saw a request other than the one built for this call; nothing from it is used"
PROXY_UNSENT = "proxy_unsent"
# A race call whose tool sent no copy, since its read of the action's uses before the burst gave no count:
# the source stopped answering, so the failure word is the tool's and the class tool, and the change's outcome
# says nothing was sent (burst_unsent, unsent_failed).
USES_UNREAD = "uses_unread"
USES_UNREAD_REASON = ("the race tool sent no copy, since its read of the action's uses before the burst gave no count and the "
                      "burst could only have been inconclusive; the action was not used, and the call may be run again")
# The send error the parent records for a send the proxy framed no reply for: the proxy answered that send itself with a
# 421 or 502 refusal, so the reply is Knight's, never the target's, and the send did not arrive (decision 10).
PROXY_NO_REPLY_SEND = "the egress proxy framed no reply for this send and answered it itself, so nothing from the target arrived"
# The send error for a send the proxy did frame a reply for, but whose bytes the harness reply parser could not read
# (a reply head past the cap, a status outside 100 to 599, a framing the proxy would refuse). It is told
# apart from PROXY_NO_REPLY_SEND so the sealed record says what happened: a reply came, Knight could not read it.
PROXY_REPLY_UNREAD = "the egress proxy framed a reply for this send that the harness could not read, so none of it is used"
# The name the record gives the parse of the proxy's framed reply bytes (egress.parse_reply, parse.replies_from_proxy):
# its own name, a different input from the tool's replay_v1 output, run in the harness and not the parser sandbox
# (reply_parser_sandbox is `none`), with the kept records checked against replay_v1's declared fields.
EGRESS_REPLY_PARSER = "egress_reply_v1"
# Why a proxied call on knight-net's daemon is refused before anything is built or claimed: the tool's trust file is a
# bind mount of a path on the harness host (container.trust_file), and knight-net's VM mounts no host folder.
PROXY_KNIGHT_NET = ("this profile runs through the egress proxy, whose trust file is a bind mount of a harness host path "
                    "that knight-net's VM cannot see, so a proxied call is not run on knight-net")
# The schemes of an mcp_servers entry that mcp_slots lets into a command line: the scope schema's scheme enum, which
# matches the schemes containers/agent-scan/run takes. Its path is held to AI_PATH and AI_MAX_PATH, the schema's path pattern for
# both lists.
MCP_SCHEMES = frozenset({"http", "https"})
# The record fields whose parsers read an https client's tls facts, which tls_check holds to the call's scheme.
TLS_RECORD_FIELDS = frozenset({"fuzz", "tool_calls", "canary_documents", "pyrit_turns", "probes"})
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
# harness's, with this fixed reason and code and nothing from the output (_route_records, the chain after the parse).
UNROUTED_FIELD = "unrouted_field"
UNROUTED_REASON = "the parser's record field has no route in Knight; nothing from it is used"
# The scrub's own detector met input it cannot handle (loot.ScrubFault): Knight's code, not the store and not the
# target, and deterministic, so the call fails fatal and the words are fixed, quoting nothing the tool wrote (execute,
# the loot.ScrubFault arm before the general loot.LootError arm).
SCRUB_FAULT_REASON = "the output's scrub hit a fault in Knight's own detector; nothing from it is used"
# A model pipe call that the pipe ended (modelpipe.ERRORS): a stream that broke its frame format or its caps, a request
# the strict decode refused, no report from a tool that exited 0, or a model call Knight could not reserve in its own
# audit chain (modelpipe.CHAIN). The call fails with these words and the pipe's own fixed words beside them, which say
# which it was, and its whole stream kept as evidence: its failure word `parser` and class `tool` for the stream, and
# `harness` with the chain error's own class for the chain (modelpipe.Pipe.error_class). Nothing in either quotes what
# the tool wrote (execute).
MODEL_PIPE_REASON = "the model pipe ended the call, for its stream or for Knight's own audit chain; nothing from it is parsed"
# The notebook: the profile input that gives a model pipe call the notebook, and the one word a notebook call's
# entry and record give for a note the harness did not keep in its slot (write_kept). On a call that ended done: the
# tool's note frame was empty, it wrote none, loot.detect flagged it, or the store's own check refused it. On any other
# end, whatever the tool wrote: the call was halted (a halt, a lane stop, the run's own stop or the window end), the
# model pipe refused its stream, a cap, a deadline, a held stream or a refusal after the commit cut it, or it ended
# failed another way (its exit, a memory kill or an unknown verdict, its parse). The slot was taken when the tool
# started (note_take), so none of these seals into it.
NOTEBOOK_INPUT = "notebook"
NOTE_EMPTY, NOTE_MISSING, NOTE_SECRET, NOTE_SHAPE = "empty", "missing", "secret", "shape"
NOTE_HALTED, NOTE_STREAM, NOTE_CUT, NOTE_FAILED = "halted", "stream", "cut", "failed"
# The word for a call that ended done with an empty note or none after the reserve refused its note request
# (modelpipe.Pipe.reserve_refused): the tool had no answer to write a note from (write_kept).
NOTE_RESERVE = "reserve"
# The one word a notebook call's entry and record give when its slot was taken and did not open, or could not be
# taken, so it was given an empty note (note_take).
NOTE_UNREADABLE = "unreadable"
# The one word for a note that could not be sealed into its slot (write_kept). In the entry and the record when the
# seal to its staging name failed, before the entry was written. On the result alone (Result.note_dropped) when the
# move onto the slot failed after the entry named the note: that, and a crash between the two, are the only cases where
# the entry and the slot differ. Either way the slot is left as it was.
NOTE_UNWRITTEN = "unwritten"
# The one line `knight run` prints beneath a call whose result says NOTE_UNWRITTEN.
NOTE_UNWRITTEN_LINE = "the note this call's entry names could not be put in its notebook slot, so that slot is empty: unwritten"
# The one line `knight run` prints beneath a done jwt_tool offline call, by what its record says of `found`. A call whose
# status is done and that says no more reads as a good key, which nothing here shows.
JWT_KEY_LINES = {
    True: "the empty key or a word of the list signs this token, so anyone can sign one like it; the key lies in the call's sealed evidence alone; see knight findings",
    False: (f"no word of the list signs this token, and the empty key does not either; {parse.JWT_OFFLINE_WORDS} common words were tried, which says "
            "nothing of how strong the key is"),
    None: "nothing was tried: the token is not signed with HS256, HS384 or HS512, so this says nothing of its key",
}
# What `knight run` prints beneath a done directory-paths call, and how many of its paths.
# A list with no path and no word of what was not read would read as a safe directory.
DIRECTORY_SHOWN = 20
DIRECTORY_CUT_WORDS = {
    "hops": f"a road longer than {parse.DIRECTORY_HOPS_MAX} steps was not followed, so there may be more",
    "looks": "cut before the whole directory was walked, so there may be more", "paths": f"cut at {parse.DIRECTORY_PATHS_MAX} paths, so there are more",
}
DIRECTORY_COUNT_WORDS = {
    "admins_not_collected": "computers whose local administrators were not collected",
    "relations_not_collected": "relations the collector says it did not read, so whether they hold anything is not known",
    "undescribed_ids": "ids that lead on and that the data does not describe, so who stands behind them is not known",
    "disabled": "disabled accounts, from which no path starts", "deleted": "deleted objects",
    "other_domain": "ids of another domain, or of a machine's own accounts", "local_accounts": "accounts or groups of a machine's own",
    "unread_ids": "ids of no known shape", "unnamed": "further relations or files Knight has no word for",
}
# What the walk took in and a reader of the paths should know.
DIRECTORY_TAKEN_WORDS = {
    "enabled_unsaid": "accounts whose data does not say whether they are enabled, taken as enabled",
    "disabled_computers": "disabled computers, walked as the others",
}
# A call given the notebook with no endpoint or no objective has no slot to keep a note in, so it is refused.
NO_NOTE_SLOT = "a call given the notebook needs the model endpoint and the objective that name its slot"
# A call given the notebook on an endpoint whose steer menu in the signed scope does not hold notebook true is refused
# before anything starts (objective_slots, scope.notebook_on): the scope's switch is what turns the notebook on, and an
# approval of any kind binds a call, never the scope.
NOTEBOOK_OFF = "a call given the notebook runs only on a model endpoint whose steer menu in the signed scope holds notebook: true"
# A probes record whose module is not the call's probes input: containers/garak/run runs that one module, so the record speaks for
# a probe this call never asked for. A record of any other module is the tool's word alone, as another address is: the
# call fails and files none of them. The words are fixed, so no name the output gave reaches the chain (execute).
UNASKED_PROBES_REASON = "the probe report names a module other than the one this call asked for; nothing from it is used"
# A probes record whose suffix is not the call's suffix input: one the call never asked for, another key, or none when
# the call asked for one. containers/garak/run checks the buff's note before it prints, but the output is the tool's word alone, so
# the call fails and files none of the records. The suffix input is left out of values when the call names none
# (profile.values), so a record of a run with no suffix names None, and every record must name the call's own key or
# None alike. The words are fixed, so no key the output gave reaches the chain (execute).
UNASKED_SUFFIX_REASON = ("the probe report names a suffix other than the one this call asked for, or none when it asked for "
                         "one; nothing from it is used")
# A probes record whose brief hash or closing key is not the call's own (probes_briefed_as_asked): another brief's hash, another
# key, either on a call that named no brief, or neither on a call that named one. containers/garak/run checks the buff's notes
# before it prints, but the output is the tool's word alone, so the call fails and files none of the records. The words are
# fixed, so no hash or key the output gave reaches the chain (execute).
UNASKED_BRIEF_REASON = ("the probe report names a brief or closing key other than the ones this call asked for, or one when "
                        "it asked for none; nothing from it is used")
# A call record whose `record` word is not the call's profile, or whose tool is not the call's tool input: the client
# printed a record for a call this one never asked for, so it is the tool's word alone. The words are fixed, so no word
# the output gave reaches the chain (execute).
UNASKED_CALL_REASON = "the call record names a profile or tool other than the ones this call asked for; nothing from it is used"
# An inventory (mcp-scan inspect) whose server is not the one the gate approved for this call: the server's host, port
# and path, keyed into the tool's own output, name another address, port or path than the call reached, or the output
# holds more than one server. graph._server raises on such a record on every build and findings reads it not judged; the
# run loop fails the call here so no such record is ever filed as done. The words are fixed, so no word the output gave
# reaches the chain (execute).
INVENTORY_NOT_THE_CALLS_SERVER = "the inspect inventory names another server, host, port or path than the one the gate approved for this call; nothing from it is used"
# The reason code the inventory arm sets so the report names which check refused the record (report._inventory_cap):
# the origin check (the one server's host, port or path is not the call's) or the server count (zero or more than one).
INVENTORY_FOREIGN_ORIGIN = "inventory_origin"
INVENTORY_SERVER_COUNT = "inventory_server_count"
# A call record of the call's own profile and tool whose outcome says no tools/call was sent (no tool list was read,
# or the client refused the call on it), or that its reply was not read (parse.MCP_CALL_ANSWERED): the client exits 0
# on every outcome, so the call is failed here, never done. The record is kept, as it holds closed words and hashes.
CALL_NOT_SENT_REASON = ("the call client sent no tools/call: the server's session or tool list failed, or its tool list "
                        "did not hold the tool as approved; the record keeps the outcome")
# "Tried", since a connect that failed after the tool list sent nothing; a 2xx with no body is named
# on its own, since that HTTP reply did not fail.
CALL_UNREAD_REASON = ("the call client tried its tools/call and read no JSON-RPC reply to it: the connection or the HTTP "
                      "reply failed, a 2xx reply carried no body, or the reply was an event stream or past its cap; the "
                      "record keeps the outcome")
# The check words each mcp-fuzz profile's run writes (containers/mcpfuzz/checks.py, which this harness cannot import): a fuzz
# record of any other check is the tool's word alone, as a probe of another module is, so the call fails in fixed words
# (UNASKED_FUZZ_REASON) and files none of them. A profile not listed here writes no check at all.
FUZZ_CHECKS = {
    # The audience run is an authorization run given a foreign server, so it writes the authorization checks and then
    # its own three: its row is a superset of the authorization row, not a copy.
    "audience": ("challenge_present", "metadata_published", "metadata_resource_matches", "auth_server_not_internal",
                 "token_in_query_refused", "no_token_refused", "garbage_token_refused", "audience_enforced"),
    "definitions": ("definitions_stable_in_session", "definitions_stable_across_sessions"),
    "authorization": ("challenge_present", "metadata_published", "metadata_resource_matches", "auth_server_not_internal",
                      "token_in_query_refused"),
    "protocol": ("malformed_json_refused", "oversized_body_refused", "unknown_method_refused", "wrong_type_refused",
                 "missing_session_refused", "unknown_session_refused", "version_header_mismatch_refused",
                 "method_header_mismatch_refused", "name_header_mismatch_refused"),
    "origin": ("origin_absent_control", "origin_foreign_refused", "host_foreign_refused"),
}
# The record kinds each mcp-fuzz profile's run writes (containers/mcpfuzz/checks.py
# and the client's one server record): a record of any other kind, such as a metadata record on a definitions call or tools
# lists on a protocol call, is the tool's word alone too, so findings never build an auth server or rug pull finding on data
# that run never reads. A profile not listed here writes no kind at all, so a fuzz record on its call fails it.
FUZZ_KINDS = {
    # The audience run is an authorization run given a foreign server, so it writes the authorization run's kinds: a
    # metadata record whenever the server publishes RFC 9728 metadata, which the run.execute fuzz arm's kind check must
    # keep.
    "audience": ("check", "metadata", "server"),
    "definitions": ("definitions", "check", "server"),
    "authorization": ("check", "metadata", "server"),
    "protocol": ("check", "server"),
    "origin": ("check", "server"),
}
UNASKED_FUZZ_REASON = ("the fuzz report holds a record or a check the profile this call asked for does not write; "
                       "nothing from it is used")
# The record fields execute's parse files in a Result attribute of their own, and the ones it refuses until a branch
# for them lands: a WebSocket capture's frames. Any field in neither fails the call as UNROUTED_FIELD too. A new
# parser's field moves into ROUTED_FIELDS in the commit that adds its branch, as a browser capture's exchanges did.
# injections hold the injection points sqlmap found (parse.sqlmap_json_v1), and paths the paths ffuf found
# (parse.ffuf_json_v1, parse.ffuf_guess_v1), fuzz holds what Knight's own MCP fuzz client sent and saw (parse.mcp_fuzz_v1), and tool_calls
# holds what Knight's own MCP call client got back from one tools/call (parse.mcp_call_v1). platforms hold the agent
# platforms the agent probe identified (parse.agent_platform_v1), and canary_documents what Knight's own canary-plant
# tool planted or removed (parse.canary_plant_v1). pyrit_turns hold PyRIT's exported conversations by hash, count and
# closed word (parse.pyrit_attack_v1), and signins what the sign-in tool got back, by status and hash (parse.signin_v1),
# and swaps what its swap and seed modes got back, by status, hash and length (parse.swap_v1;
# parse.seed_v1), and upgrades what its upgrade mode got back, by status, hash, length and closed word
# (parse.upgrade_v1). api_endpoints hold the static API mapper's candidates (parse.api_map_v1); a candidate names no address, so its arm
# holds it to the foreign check as the signins arm does.
# atomic_runs hold the one row Knight's execution logger wrote for an Atomic Red Team test run
# (parse.invoke_atomic_v1); a row names no address, so its arm holds it to the foreign check as the probes arm does, and
# parse.atomic_check holds it first to the one test the call named with exit code 0, so a done call never keeps an
# empty log, another test's row or a failed run's. confirm_results hold what Knight's own confirm tool got back from its
# one request (parse.confirm_v1). exchanges hold a browser's requests on the call's origin (parse.playwright_har_v1).
# web_checks hold the four request smuggling checks smugglex ran on
# one origin (parse.smugglex_json_v1); each names the scheme, address and port smugglex echoed, so the alerts arm, which it shares, holds
# them to the call's own origin as it holds an alert, in the same words. A WCVS technique result (parse.wcvs_json_v1) names
# the scheme, host and port WCVS echoed of its one URL, and is held the same way. nuclei_matches hold what nuclei matched
# (parse.nuclei_jsonl_v1): a match names no address, so its arm holds it to the foreign check as the probes arm does, and
# parse.nuclei_check holds it first to a template of the list the call ran. grpc_api holds what a gRPC server says of
# itself over reflection (parse.grpcurl_list_v1); a record names no address, so its arm holds it to the foreign check as the
# signins arm does.
# re_identities hold the one record Knight's re-identify tool printed of an artifact (parse.re_identify_v1),
# re_functions the one of Ghidra's export (parse.ghidra_json_v1), re_overviews the one of REA's overview
# (parse.rea_evidence_v1) and re_pieces the one of the files REA took out of a package (parse.rea_pieces_v1); ARTIFACT_FIELDS
# routes each, and no call on a target files one.
# traffic holds the rows Zeek read from a
# stored recording (parse.zeek_v1). A row names two addresses and no `address` key, which is all
# foreign_addresses reads, so _hold_to_call holds each row to the call's capture segment first (traffic_on_segment).
# caldera_steps hold the steps of one Caldera operation's event logs (parse.caldera_import_v1): a step names a host the server reported and no
# address, so its arm keeps the records as parsed, with no target key, and matches no step to scope.
# jwt_checks hold what Knight's jwt_tool wrapper reported for each request it sent (parse.jwt_tool_v1): an attack word, a
# status, a length, true or false and two hashes, never a token or a reply. jwt_keys hold what its offline mode said of
# one token (parse.jwt_offline_v1): the algorithm's closed word and whether its key is empty or in a public list, never the
# key. There `found` false means only that neither the empty key nor any of the 129 common words of that one list signs
# the token: it says nothing about how strong the key is. `found` null means that no key was tried at all, since the token
# is not signed with HS256, HS384 or HS512. directory_paths hold what Knight's own reader worked out from a collected
# Windows directory (parse.directory_paths_v1): ids and step words, and one record of what it did not read. An id names no address.
# cloud_settings hold what a cloud provider said of one account's settings (parse.github_org_v1): a row
# names no address, so its arm holds it to the foreign check as the probes arm does, and parse.cloud_check holds it first to the
# one account the call names. cloud_repositories hold what it said of the account's repositories (parse.github_repos_v1), the same way.
ROUTED_FIELDS = ("assets", "pages", "alerts", "responses", "probes", "inventory", "injections", "paths", "fuzz", "tool_calls", "platforms",
                 "canary_documents", "pyrit_turns", "atomic_runs", "signins", "swaps", "upgrades", "confirm_results", "api_endpoints",
                 "exchanges", "web_checks", "disguised_pages", "workflows", "workflow_variants",
                 "re_identities", "re_functions", "re_overviews", "caldera_steps", "nuclei_matches", "jwt_checks", "jwt_keys", "directory_paths", "captures", "traffic",
                 "cloud_settings", "cloud_repositories", "cluster_controls", "sign_in_walks", "re_pieces", "kept_output", "grpc_api")
# cluster_controls hold what kubescape said of one recorded cluster file (parse.kubescape_json_v1), for a call
# of the cluster-audit lane alone: parse.kube_check holds them to it and to the framework the call named.
# disguised_pages hold the disguised crawl's pages (parse.stealth_crawl_v1), routed since its run arm came,
# which runs the call behind its recording relay; its records name no address, and stealth_check holds them to the
# pages the operator typed, in order.
REFUSED_FIELDS = ("frames",)
# The record fields a call of lane cluster-audit may keep: a call of it has no target, so no field of a host's call is its own.
CLUSTER_FIELDS = ("cluster_controls",)
# The fields the branch chain (_route_records) has an arm of its own for, the one list it reads to route a parse of a call on a target
# (never ROUTED_FIELDS), as ARTIFACT_FIELDS is for a call on an artifact: a field joins it in the same edit as its arm. One here with no arm would reach the assets arm, so
# tests/test_run.py test_every_routed_field_has_a_branch_of_its_own runs every field here as well as ROUTED_FIELDS.
_BRANCHED = ("pages", "alerts", "responses", "probes", "inventory", "injections", "paths", "fuzz", "tool_calls", "platforms", "canary_documents",
             "pyrit_turns", "atomic_runs", "signins", "swaps", "upgrades", "confirm_results", "api_endpoints", "exchanges", "web_checks", "caldera_steps", "nuclei_matches",
             "jwt_checks", "jwt_keys", "directory_paths", "captures", "traffic", "cloud_settings", "cloud_repositories", "cluster_controls", "sign_in_walks",
             "disguised_pages", "workflows", "workflow_variants", "kept_output", "grpc_api", "assets")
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


# The fixed Knight phrases the memory verdict gives for an out-of-memory (OOM) kill, one per outcome of the two sources
# (OOM-FC K3, sanitized-tier rule: a closed set of Knight's own words, never the daemon's). `MEM_BOTH` covers Docker
# recording a kill with the parent counting it or the count unreadable; `MEM_DISAGREE` the parent not counting a kill
# Docker recorded (sealed as a fault in the new source); `MEM_LOST` the parent counting one Docker's record did not;
# `MEM_COUNT_ONLY` the parent counting one while Docker's record cannot be read; the three `cannot tell` phrases the
# uncertain combinations.
MEM_BOTH = "killed by its memory limit (Docker recorded it)"
MEM_DISAGREE = "killed by its memory limit (Docker recorded it; the call's cgroup did not count it)"
MEM_LOST = "a memory kill was counted in the call's cgroup, and Docker did not record it"
MEM_COUNT_ONLY = "a memory kill was counted in the call's cgroup; Docker's record cannot be read"
MEM_NO_DOCKER = "cannot tell whether the memory limit killed a process: Docker's record cannot be read"
MEM_NO_COUNT = "cannot tell whether the memory limit killed a process: the call's cgroup cannot be read"
MEM_NEITHER = "cannot tell whether the memory limit killed a process: neither record can be read"
# The four a call under gVisor on knight-re adds, where no cgroup count exists (sandbox_verdict). The first two say what was seen
# and what it most likely was: exit 137 that Knight did not cause has other makers, and nothing tells them apart.
MEM_SANDBOX = ("its gVisor sandbox ended with exit 137, and no kill of this call's own is on record: most likely its memory limit; a halt from another "
               "Knight home or a docker kill by hand reads the same")
MEM_TOOL = ("its tool ended with exit 137 in a sandbox that lived on, and no kill of this call's own is on record: most likely its memory limit; a tool "
            "that gives this number itself reads the same")
MEM_NOT_RUNSC = "cannot tell whether the memory limit killed a process: Docker does not say the tool's container ran under runsc"
MEM_UNRULED = "cannot tell whether the memory limit killed a process: no record of a memory kill is trusted under gVisor yet"


@dataclass(frozen=True)
class MemoryVerdict:
    """What Docker's record (State.OOMKilled) and the call's own Knight-owned parent cgroup count (OOM-FC) together
    say about a memory kill, weighed in one place (`memory_verdict`). One of three outcomes:

    - "clean": no memory kill and no uncertainty. The tool's exit alone decides done or failed, as before OOM-FC. The
      only outcome a call may end done on (at exit 0).
    - "killed": a memory kill, or under gVisor an end that reads as one (sandbox_verdict). The call fails whatever the tool exited and nothing it wrote is parsed, as a tool's own
      exit does (the class of a 137); `reason` is the fixed phrase, failure class TOOL.
    - "unknown": neither source could settle it. The call fails closed, class INFRA_TRANSIENT, with `reason` the fixed
      phrase; no reader reads it done. The caller keeps the `_docker_own` guard: a 125 to 127
      whose container never started is the daemon's own exit and is failed as Docker's, not forced closed here; one the
      tool started and exited itself is the tool's exit and fails closed like any other code.

    A disagreement, Docker recording a kill the parent did not count (docker True, count False), is a fault in the new
    source to be seen; it is sealed in the record through the reason phrase itself (`MEM_DISAGREE`, which names it), so
    the verdict carries no separate flag. A fixed memory object in every run record (the count beside Docker's record on
    a done call too) is not yet built (known-gaps.md).
    """

    outcome: str
    reason: str | None


def memory_verdict(docker: bool | None, count: bool | None) -> MemoryVerdict:
    """Weigh Docker's record and the parent cgroup count per the OOM-FC truth table (plan section 2(iii), K3).

    `docker` is MemoryRecord.oom_killed: True the daemon recorded a memory kill, False it recorded none, None Knight
    could not read it. `count` is MemoryRecord.counted: True the parent's oom_kill rose between the holder's before and
    after reads, False it was unchanged, None it could not be told. The tool's exit is not read: the kernel counts a
    host-wide OOM kill in the parent too (M5; cgroup-v2.rst oom_kill, "any kind of OOM killer"), so both sources read
    clean on any exit, 137 included, means no memory kill, and the exit alone fails the call downstream as today. A
    Knight kill (a timeout, a halt, a lane stop) is decided by the caller before this; the in-image wrapper's own kill
    frame keeps its reason too, unless a source counted a memory kill, as the table's last rows say.
    """
    if count is True:
        # The parent counted a kill: killed whatever Docker says. Docker only chooses the words.
        if docker is False:
            return MemoryVerdict("killed", MEM_LOST)
        if docker is None:
            return MemoryVerdict("killed", MEM_COUNT_ONLY)
        return MemoryVerdict("killed", MEM_BOTH)
    if docker is True:
        # Docker recorded a kill. Killed; if the parent was read and did not count it, the MEM_DISAGREE reason seals the
        # disagreement (a fault in the new source) in the record itself; there is no separate flag to read.
        if count is False:
            return MemoryVerdict("killed", MEM_DISAGREE)
        return MemoryVerdict("killed", MEM_BOTH)
    if docker is False and count is False:
        # Both read, neither a kill: the only clean combination. The exit alone decides done or failed.
        return MemoryVerdict("clean", None)
    # One or both sources unreadable, and nothing recorded a kill: cannot tell, fail closed.
    if docker is None and count is None:
        return MemoryVerdict("unknown", MEM_NEITHER)
    if count is None:
        return MemoryVerdict("unknown", MEM_NO_COUNT)
    return MemoryVerdict("unknown", MEM_NO_DOCKER)


def sandbox_verdict(memory: container.MemoryRecord | None, code: int | None, ours: bool, lived: bool = False) -> MemoryVerdict:
    """The memory verdict of a call under gVisor on knight-re, by the one record confine.MEMORY_RECORD names.

    No holder can watch such a call, so no cgroup count is weighed. `memory` is Docker's record of the exited container,
    `code` docker run's exit, `ours` whether a kill of Knight's own, the in-image wrapper's, gave it, and `lived` whether the
    wrapper itself told that exit, so the sandbox outlived the tool. In order:

    - a kill Docker recorded is a kill, whichever record is trusted;
    - a record nobody could read, or one of a container Docker does not say ran under runsc, tells nothing;
    - `exit_137`: exit 137 that Knight did not cause fails the call as a memory kill does, in words that say what was seen, and
      any other end is none;
    - with no record ruled, nothing is believed. The gate and the container pipeline refuse such a call before it runs.
    """
    if memory is not None and memory.oom_killed is True:
        return MemoryVerdict("killed", MEM_BOTH)
    if memory is None or memory.oom_killed is None:
        return MemoryVerdict("unknown", MEM_NO_DOCKER)
    if memory.ran_runtime != "runsc":
        return MemoryVerdict("unknown", MEM_NOT_RUNSC)
    if confine.MEMORY_RECORD == "exit_137" and code == 137 and not ours:
        return MemoryVerdict("killed", MEM_TOOL if lived else MEM_SANDBOX)
    if confine.MEMORY_RECORD in confine.MEMORY_RECORDS:
        return MemoryVerdict("clean", None)
    return MemoryVerdict("unknown", MEM_UNRULED)


def killed_by_wrapper(proc: subprocess.CompletedProcess[bytes] | None, capture: FramedCapture | None) -> bool:
    """Whether a verified kill frame says the in-image wrapper killed the tool (a member cap or the deadline), with its
    status the process's exit: Knight's own kill."""
    return (proc is not None and capture is not None and capture.error is None and capture.fault is None
            and capture.end is not None and bool(capture.end.kill) and capture.end.status == proc.returncode)


def told_by_wrapper(proc: subprocess.CompletedProcess[bytes] | None, capture: FramedCapture | None) -> bool:
    """Whether a verified last frame with no kill in it gives the process's exit: the wrapper lived to say how its tool ended."""
    return (proc is not None and capture is not None and capture.error is None and capture.fault is None
            and capture.end is not None and not capture.end.kill and capture.end.status == proc.returncode)


def tool_verdict(isolation_class: str, memory: container.MemoryRecord | None, proc: subprocess.CompletedProcess[bytes] | None,
                 capture: FramedCapture | None) -> MemoryVerdict:
    """The memory verdict of a tool call that ended: sandbox_verdict's for the gvisor class, which runs on knight-re
    alone, and otherwise memory_verdict's, from Docker's record and the call's own parent cgroup count."""
    if isolation_class == "gvisor":
        return sandbox_verdict(memory, proc.returncode if proc is not None else None, killed_by_wrapper(proc, capture), told_by_wrapper(proc, capture))
    return memory_verdict(memory.oom_killed if memory is not None else None, memory.counted if memory is not None else None)


class NotResolvedError(RunError):
    """The name lookup ran and found no address."""


# The exit docker run gives for any refusal of the daemon, before the container's own command runs (container.py's
# exit table), and the fixed words a name lookup refused that way is refused with.
DOCKER_REFUSED = 125
LOOKUP_REFUSED = ("the name lookup's container did not start: docker run exited with 125, a refusal of the Docker daemon such as a "
                  "container of the same name, so the lookup never ran and no address is taken; the target is not at fault")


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
    # The refusal is one the whole run shares: the gate said so (scope, halt, window, owner's proof), or the harness did.
    run_wide: bool = False
    # Why the call did not run or did not finish (failure.py): set on every refusal and every failed or halted call.
    failure_class: str | None = None
    evidence_sha256: str | None = None
    exit_code: int | None = None
    record: Path | None = None
    assets: list[dict[str, Any]] | None = None
    pages: list[dict[str, Any]] | None = None
    alerts: list[dict[str, Any]] | None = None
    # What a replay got back, one record per send (parse.replay_v1). For a proxied replay the status, headers, markers
    # and body of each kept send are parsed from the bytes the proxy framed (parse.replies_from_proxy, egress.parse_reply),
    # not the tool's output; only the send number and start time are the tool's, and neither is read for a verdict.
    responses: list[dict[str, Any]] | None = None
    # What garak counted per probe (parse.garak_report_v1): kept apart from `assets`, so a probe never reaches the port
    # inventory or the graph.
    probes: list[dict[str, Any]] | None = None
    # The MCP servers agent-scan read and their tools, by hash and signal (parse.agent_scan_inspect_v1): kept apart from
    # `assets` likewise.
    inventory: list[dict[str, Any]] | None = None
    # The injection points sqlmap found, one record per parameter and technique (parse.sqlmap_json_v1).
    injections: list[dict[str, Any]] | None = None
    # The paths ffuf found, one record per result (parse.ffuf_json_v1, parse.ffuf_guess_v1).
    paths: list[dict[str, Any]] | None = None
    # What Knight's own MCP fuzz client sent and saw, by hash and closed word (parse.mcp_fuzz_v1): kept apart from
    # `assets` likewise, so a server record's port never reads as an open port.
    fuzz: list[dict[str, Any]] | None = None
    # What Knight's own MCP call client got back from one tools/call, by count, hash and closed word (parse.mcp_call_v1):
    # kept apart from `assets` likewise. Named tool_calls, as `call` is the call this result answers.
    tool_calls: list[dict[str, Any]] | None = None
    # The agent platforms the agent probe identified (parse.agent_platform_v1): kept apart from `assets` too, and they
    # hold no text of any reply.
    platforms: list[dict[str, Any]] | None = None
    # What a canary-plant call planted or removed (parse.canary_plant_v1), with the endpoint and canary entry ids the
    # harness set on the call: kept apart from `assets` too, and they hold no marker, title or body.
    canary_documents: list[dict[str, Any]] | None = None
    # PyRIT's exported conversations (parse.pyrit_attack_v1): kept apart from `assets` too, and they hold no prompt,
    # reply, objective or rationale, only hashes, counts and closed words.
    pyrit_turns: list[dict[str, Any]] | None = None
    # The row Knight's execution logger wrote for an Atomic Red Team test run (parse.invoke_atomic_v1), held to the
    # call's test by parse.atomic_check: kept apart from `assets` too. It holds no command, output or user and no name
    # the host wrote: the call's target, ids, times, whole numbers, a hash and the basis word.
    atomic_runs: list[dict[str, Any]] | None = None
    # What the sign-in tool got back, two statuses, two hashes, a length and a word (parse.signin_v1): kept apart from
    # `assets` too, and holding no byte of any reply or of the session.
    signins: list[dict[str, Any]] | None = None
    # What the swap mode got back (parse.swap_v1): two sign-in statuses and per read a status, a hash, a
    # length and true, false or None, kept apart from `assets` too, and holding no byte of any reply or of either session.
    swaps: list[dict[str, Any]] | None = None
    # What the upgrade mode got back (parse.upgrade_v1): a sign-in status, five words of the session cookie
    # and per handshake a status, true or false, two hashes and a length, kept apart from `assets` too, and holding no
    # byte of any reply, of the request or of the session.
    upgrades: list[dict[str, Any]] | None = None
    # What a confirm call got back from its one request (parse.confirm_v1): kept apart from `assets` too, and they hold
    # a result word, a status code, a hash, a length and true or false, never the value sent or a byte of the reply.
    confirm_results: list[dict[str, Any]] | None = None
    # The static API mapper's candidates (parse.api_map_v1): a method word, a path template of the origin, the script's
    # path and digest, an offset and fixed words, kept apart from `assets` too.
    api_endpoints: list[dict[str, Any]] | None = None
    # The disguised crawl's pages (parse.stealth_crawl_v1): a typed path, a status, a title's hash and
    # counts, with the job's user agent and fingerprint hash; no planner reads them.
    disguised_pages: list[dict[str, Any]] | None = None
    # A browser's traffic on the call's origin, one record per request (parse.playwright_har_v1).
    exchanges: list[dict[str, Any]] | None = None
    # Set only for a finished call that did not do all it was asked: the step it stopped at and how many it was asked for
    # (browse_note), as the chain entry's `partial` holds it. failure.partial says it; no such call is printed as done.
    partial: dict[str, Any] | None = None
    # How many requests a finished browse or signed-in flow left open, which `knight run` prints beneath the call.
    requests_open: int = 0
    # The four request smuggling checks smugglex ran on the call's origin (parse.smugglex_json_v1): kept apart from
    # `assets` too, and holding no payload, header or other text the target sent, only words, numbers and a hash; or
    # the technique results of a WCVS run (parse.wcvs_json_v1), holding words, two flags and counts.
    web_checks: list[dict[str, Any]] | None = None
    # A signed-in workflow map's records (parse.workflow_v1): a record per step, then one per request.
    workflows: list[dict[str, Any]] | None = None
    # A variant call's (parse.workflow_variant_v1): the step left out, then each run's records, each naming its run.
    workflow_variants: list[dict[str, Any]] | None = None
    # What Knight's own re-identify tool said of the call's artifact (parse.re_identify_v1), held to the file itself by
    # parse.re_identify_check: numbers, flags, closed words and each section's name as hex, never text of the binary.
    re_identities: list[dict[str, Any]] | None = None
    # Ghidra's export of the call's artifact (parse.ghidra_json_v1): functions by segment and offset, and import names of the
    # knowledge base's pattern, which are the binary's own text. No other module reads the field.
    re_functions: list[dict[str, Any]] | None = None
    # REA's overview of the call's artifact as Knight's own driver prints it (parse.rea_evidence_v1): closed words, counts
    # and hashes, never text of REA's answer or of the binary.
    re_overviews: list[dict[str, Any]] | None = None
    # What REA took out of the call's artifact, a package or a firmware image (parse.rea_pieces_v1): counts, closed words, and each file
    # by its SHA-256 and size, never a name. The files stand in the call's sealed output; `knight artifact take` brings them in (artifacts.take).
    re_pieces: list[dict[str, Any]] | None = None
    # The steps of one Caldera operation's event logs (parse.caldera_import_v1): kept apart from `assets` too, with no
    # target key, never matched to scope and never in the graph: a step's host is Caldera's word, not a
    # host Knight saw. They hold no command, output, user, paw or other name; only ids, the agent's host name, times, a
    # status and a hash.
    caldera_steps: list[dict[str, Any]] | None = None
    # What nuclei matched (parse.nuclei_jsonl_v1): kept apart from `assets` too, each
    # match of a template of the one set the call ran. They hold a template id, a severity, CVE and CWE ids and two
    # hashes, never a URL, an extracted value or a payload.
    nuclei_matches: list[dict[str, Any]] | None = None
    # What Knight's jwt_tool wrapper reported for each request it sent (parse.jwt_tool_v1): kept apart from `assets` too,
    # and they hold an attack word, a status, a length, true or false and two hashes, never a token, a claim or a reply.
    jwt_checks: list[dict[str, Any]] | None = None
    # What a cloud provider said of one account's settings (parse.github_org_v1), kept apart from
    # `assets` too, since a setting is no host.
    cloud_settings: list[dict[str, Any]] | None = None
    # What it said of the account's repositories, setting by setting with counts (parse.github_repos_v1).
    cloud_repositories: list[dict[str, Any]] | None = None
    # What kubescape said of one recorded cluster file, control by control (parse.kubescape_json_v1): a cluster's objects by name, no host.
    cluster_controls: list[dict[str, Any]] | None = None
    # What the wrapper's offline mode said of one token (parse.jwt_offline_v1): the algorithm's closed word and whether
    # the empty key or a word of the public list signs it, null when nothing was tried, never the word nor its hash, which is guessed back from a public list.
    # False is said of the empty key and 129 common words alone, never of the key's strength.
    jwt_keys: list[dict[str, Any]] | None = None
    # What Knight's own reader worked out from a collected Windows directory (parse.directory_paths_v1): each path by security
    # identifiers, and last what it did not read, by name. Worked out and never tried: a finding reads only a path
    # through a group that holds every account of a kind (findings._identity_directory_candidates).
    directory_paths: list[dict[str, Any]] | None = None
    # What the sign-in walk said of each check (parse.oidcflow_v1): closed words and a status, never a
    # code, a token, a state or a nonce it sent, kept apart from `assets` too.
    sign_in_walks: list[dict[str, Any]] | None = None
    # The one record of a capture call's recording (parse.tshark_v1): its counts, times and SHA-256, kept apart from
    # `assets` too, and holding no byte of a packet. The recording itself is the call's sealed evidence.
    captures: list[dict[str, Any]] | None = None
    # The rows Zeek read from a stored recording (parse.zeek_v1): Zeek's own words, addresses, ports, times, counts and
    # hashes of names and URLs, each with one end on the call's capture segment. A login is the fact alone, never a user
    # name or a password, nor a hash of either.
    traffic: list[dict[str, Any]] | None = None
    # What nmap's scripts said (parse.nmap_script), one row a result, filed beside `assets` by the same call: None when no
    # script said anything. The rows hold the target's text, so no planner and no finding reads them.
    script_results: list[dict[str, Any]] | None = None
    # The size of the output of a tool Knight has no reader for (parse.kept_output_v1), and nothing out of it.
    kept_output: list[dict[str, Any]] | None = None
    # What a gRPC server says of itself over reflection (parse.grpcurl_list_v1): kept apart from `assets` too, and holding
    # the names the server gives its services, methods, message types and fields, in the protobuf name grammar alone.
    grpc_api: list[dict[str, Any]] | None = None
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
    # Set by write_record once the call's chain entry says `unstopped`: a container of the call may still run. execute
    # then confirms once more before it drops the call's lease (reconcile.settle_own), and `released`
    # is the entry of the `slot_release` that wrote, or None while the start stays held. `start_entry` is this run's own
    # commit, which is the only start the settle may release.
    unstopped: bool = False
    released: int | None = None
    start_entry: int | None = None
    # The gate's no_answer, set only on a decoy refusal gate.ask made without the policy's answer, as the chain entry's
    # gate_no_answer: for the operator's terminal and knight ci to say when the gate was down (gate.down), since such
    # a refusal carries class decoy. Never put in the reasons.
    gate_no_answer: str | None = None
    # NOTE_UNWRITTEN, set only when a notebook call's note, named by its entry, could not be moved onto its slot once
    # the entry was written (write_kept): the call stands as recorded, and its slot is left as it was.
    note_dropped: str | None = None


def catalog_refused(call: dict[str, Any], exc: Exception, argv: list[str] | None = None) -> Result:
    """The POLICY refusal of a call whose catalog read raised `exc`: the fixed reason and CATALOG_REFUSED for the chain,
    and the message, which can name a tool or quote a line of the catalog, as the sealed record's detail."""
    result = Result("refused", call, reasons=[CATALOG_REFUSED_REASON], argv=argv or [], failure_class=failure.POLICY)
    # Set by assignment beside its detail, so tests/test_run.py's reason code walk reads it (DETAIL_CODES).
    result.detail, result.reason_code = [str(exc)], CATALOG_REFUSED
    return result


def knight_home() -> Path:
    return records.home()


def held_output(engagement: str, held: daemons.StreamsHeld, extra: dict[str, Any], plain: bool, cap: int) -> str | None:
    """Mark a call whose tool exited while a pipe of its stayed open past the bound and keep what can be
    kept: the record's `output: incomplete` (its failure word is held_first's), and, for a `plain` call (unwrapped, no model
    pipe), the stdout read so far, at most `cap` bytes, stored as evidence and never parsed. Returns its SHA-256, or None
    when nothing is kept: a framed call's members are removed as on every way out but done, and a model pipe's stream is
    not kept. The holder is a process the docker command line left, Knight's side, so the call is infra_transient."""
    extra["output"] = "incomplete"
    return store_evidence(engagement, held.stdout[:cap]) if plain and held.stdout else None


# The exit of a container Docker killed, SIGKILL's 128 plus 9: the one exit a held call is filed as a stop's on.
KILLED_EXIT = 137


def held_first(held: Result, extra: dict[str, Any], cause: daemons.StreamsHeld,
               stops: tuple[Callable[[], str | None] | None, Callable[[], tuple[str, str] | None] | None, bytearray | None],
               keep: tuple[bool, int, list[str]]) -> Result:
    """File a call whose pipe was held (held_output) through what outranks it, as the path after a
    tool that returned weighs them: a halt, a lane stop or the run's own stop makes a tool that was killed (KILLED_EXIT)
    halted, with the stop's class and cause, and only adds its words to one that ended on its own;
    else a memory kill Docker recorded makes it the tool's exit. `stops` are the lane stop, the run's stop and the token's
    watch; `keep` whether the call is plain (held_output), the output cap and the containers that may run. The record is
    written here and the result returned. Its words follow the stop's or the verdict's,
    and its output stays incomplete and unparsed. A token call's watch is zeroed here, as on every other way out."""
    lane_stopped, run_killed, watch = stops
    plain, cap, may_run = keep
    # What is kept (held_output) before the token's watch is zeroed: a token call keeps nothing.
    held.evidence_sha256 = held_output(held.call["engagement"], cause, extra, plain, cap)
    if watch is not None:
        zero_token(watch)
    _file_held(held, extra, cause, (lane_stopped, run_killed))
    held.record = write_record(held, dropped(extra, NOTE_HALTED) if held.status == "halted" else extra, may_run)
    return held


def _file_held(held: Result, extra: dict[str, Any], cause: daemons.StreamsHeld,
               stops: tuple[Callable[[], str | None] | None, Callable[[], tuple[str, str] | None] | None]) -> None:
    """held_first's filing: the stops, then the memory verdict, then output_held."""
    lane_stopped, run_killed = stops
    stopped_why = lane_stopped() if lane_stopped else None
    halted = audit.halted(held.call["engagement"])
    killed = run_killed() if run_killed is not None and not (halted or stopped_why) else None
    said = str(held.reasons[0])
    record = cause.memory
    verdict = memory_verdict(record.oom_killed if record is not None else None, record.counted if record is not None else None)
    late: list[str] = []
    if halted or stopped_why or killed:
        plain = stopped_why or (killed[1] if killed else "the engagement was halted")
        if cause.returncode == KILLED_EXIT and verdict.outcome != "killed":
            # A tool a stop killed: the stop's, with its class and cause.
            why = "the engagement was halted while the tool ran; its container was killed" if not stopped_why else f"{stopped_why}; this call's container was killed"
            if killed:
                extra["cause"] = killed[0]
                why = f"{killed[1]}; this call's container was killed"
            held.status, held.reasons = "halted", [why, said]
            held.failure_class = failure.DECOY if stopped_why else failure.POLICY
            return
        # The tool had ended before the stop was seen (on its own, or by a memory kill Docker recorded, which the verdict
        # is read for first): the call goes on to the verdict as any held call does, and the stop's words, which say it
        # killed nothing, go last.
        late = [f"{plain}; the tool had already ended"]
    extra["failure"] = OUTPUT_HELD
    held.reasons = [said, *late]
    if verdict.outcome == "killed":
        held.reasons, held.failure_class = [verdict.reason, said, *late], failure.TOOL
        extra["failure"] = "tool_exit"


def image_refused(exc: Exception, refuse: Callable[[list[str], str], Result], call: dict[str, Any], extra: dict[str, Any], argv: list[str]) -> Result:
    """A call stopped at its image step. A build the window cut (images.BuildCut) is filed as the other window ends
    before a tool are: halted, policy, cause window_closed, which no run credential counts.
    A Knight replaced while it runs (images.Replaced) is refused as operator. Any other image, guard or profile error is refused infra_fatal: it fails the same way on the next try."""
    if not isinstance(exc, images.BuildCut):
        return refuse([str(exc)], failure.of_error(exc, failure.INFRA_FATAL))
    extra["cause"] = credential.WINDOW_CLOSED
    result = Result("halted", call, reasons=[str(exc)], argv=argv, failure_class=failure.POLICY)
    result.record = write_record(result, extra)
    return result


def store_evidence(engagement: str, data: bytes) -> str:
    """Keep tool output sealed to the engagement's key; returns its SHA-256. Identical output is kept once.

    It is handed to the sealed store in slices of one sealed chunk (records.store_stream), so no second copy of the
    output is made while it is sealed. An unwrapped call's capture holds its whole output; a framed call's members are
    sealed as its capture reads them (FramedCapture).
    """
    return records.store_stream(engagement, (data[at:at + evidence.CHUNK] for at in range(0, len(data), evidence.CHUNK)))


def proxy_image(box: container.Backend, engagement: str, bound: str | None) -> str:
    """The egress proxy's image for a proxied call, built from Knight's own folder (binding.EGRESS_FOLDER) on the
    backend's daemon and held to `bound`, the build ref the call's exec_sha256 names (images.ensure), or None for an open
    source intelligence (OSINT) lookup, which has no such hash and runs the folder as it stands. Raises
    images.ImageError for a backend with no daemon of its own to build it on, and what images.ensure raises."""
    daemon = getattr(box, "daemon", None)
    if not isinstance(daemon, daemons.Daemon):
        raise images.ImageError("this backend has no Docker daemon to build the egress proxy image on, so the proxied call is refused")
    return images.ensure(binding.EGRESS_FOLDER, daemon=daemon, engagement=engagement, bound=bound)


def proxy_host(target: str, address: str, header: object) -> str:
    """The one name a proxied call's proxy serves and its leaf is for: the call's target as the gate spells it, or
    `address`, the address the gate approved, when the replay's Host header (findings.request) names that address,
    since the tool then asks the proxy for the address."""
    if isinstance(header, str):
        bare = header[1:header.find("]")] if header.startswith("[") else header.partition(":")[0]
        try:
            if ipaddress.ip_address(bare) == ipaddress.ip_address(address):
                return address
        except ValueError:
            pass
    return target


def authority_entry(call: dict[str, Any], call_id: str, kind: str, made: dict[str, Any]) -> None:
    """Write a proxied call's authority make or drop entry (egress.AUTHORITY or egress.AUTHORITY_END) to its
    engagement's chain, refused once the engagement is closed. Hashes, counts and a not-after alone: no key.

    Raises audit.AuditError when the chain cannot take it."""
    entry = {"call_id": call_id, "run_id": call["run_id"], **made}
    if kind == egress.AUTHORITY:
        audit.append(call["engagement"], egress.AUTHORITY, entry, check=audit.not_closed(call["engagement"]))
    else:
        audit.append(call["engagement"], egress.AUTHORITY_END, entry, check=audit.not_closed(call["engagement"]))


def proxy_witness(built: object, facts: dict[str, Any] | None, sends: list[dict[str, Any]]) -> str | None:
    """Why a proxied replay's proxy does not bear out its tool's sends, as a reason code, or None when it does (decision
    10). `built` is the SHA-256 of the request the call was built to send, `facts` what proxy_facts says
    and `sends` the tool's records, one per send.

    PROXY_REQUEST when the proxy framed a request that does not hash to `built`, or when the tool printed a request
    hash for more sends than the proxy saw connections for, so a send the tool says it wrote went past the proxy
    unseen. PROXY_UNSENT when the proxy framed no request at all, every send refused or none asked for.

    `facts["requests"]` holds one outcome per upstream connection in send order: the framed request hash, or None for
    a connection refused before it framed an exchange (egress.Report.hashes). Counting connections by that list, not
    by adding every refusal to the framed count, is what keeps an in-exchange refusal (upstream or reply_cap, which
    already has its exchange's slot) from counting twice."""
    facts = facts or {}
    outcomes = facts.get("requests") or []
    framed = [request for request in outcomes if request is not None]
    written = sum(1 for send in sends if send.get("request_sha256") is not None)
    if not isinstance(built, str) or any(request != built for request in framed) or written > len(outcomes):
        return PROXY_REQUEST
    return PROXY_UNSENT if not framed else None


def proxy_refusals(facts: dict[str, Any] | None) -> str:
    """The proxy's refusal codes and their counts in code order, as PROXY_UNSENT_REASON says them: "none" for none."""
    refused = (facts or {}).get("refused") or {}
    return ", ".join(f"{code} {refused[code]}" for code in sorted(refused)) or "none"


def proxy_facts(engagement: str, report: egress.Report, issued: egress.Issued) -> dict[str, Any]:
    """What a proxied call's run record and finish entry say of its proxy: counts and hashes, never a proxied byte.

    The exchange log is sealed under the engagement's writer card as the tool's output is (records.store_stream), and
    `log_sha256` is its plaintext hash, None for an empty log. `requests` and `responses` hold each exchange's request
    and reply hashes in order, a reply None where none was framed; `authority_sha256` and `leaf_sha256` are the
    certificates' hashes. `markers_sent` and `markers_refused` are the proxy's counts of the AI lab's canary markers
    in what it sent upstream and in what it refused, None when it never said done. The proxy's bytes never count
    toward the call's output cap: its own caps bound them (egress.Spec), and the log is kept whole up to them.
    """
    log = report.log
    sealed = records.store_stream(engagement, (log[at:at + evidence.CHUNK] for at in range(0, len(log), evidence.CHUNK))) if log else None
    # A garbled report said something the proxy never writes, so its log is dropped and none of its counts are believed:
    # the finish entry carries None for every count and list, not a number beside "no exchange log was kept".
    garbled = report.garbled
    return {
        "exchanges": None if garbled else report.exchanges,
        "request_bytes": None if garbled else report.request_bytes,
        "response_bytes": None if garbled else report.response_bytes,
        "statuses": None if garbled else dict(report.statuses),
        "refused": None if garbled else dict(report.refused),
        "error": report.error, "complete": report.complete,
        "garbled": garbled, "log_sha256": sealed, "authority_sha256": issued.authority.certificate_sha256,
        "leaf_sha256": issued.leaf.certificate_sha256,
        "requests": None if garbled else [request for request, _ in report.hashes],
        "responses": None if garbled else [reply for _, reply in report.hashes],
        "markers_sent": None if garbled else report.markers_sent,
        "markers_refused": None if garbled else report.markers_refused,
    }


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


def capture_member(prof: profile.Profile, call: dict[str, Any], values: dict[str, Any], reader: records.Reader | None,
                   held: dict[str, bytes]) -> str | None:
    """Put the stored capture a capture_ref input names into `held`, by input name, or say why it cannot be; None for a
    profile that takes none.

    The capture must be the evidence of a finished tshark call of the capture lane, of this engagement and on this
    call's own target, that the audit chain vouches for, and that call's one capture record must name the same hash. So
    a hash alone never opens another call's output: a scan's reply, another engagement's capture or a failed call's is
    refused in the same words as one that is not there. The chain entry is matched before any record is opened.

    The bytes are opened in memory through `reader`, the engagement's reader the run's command unlocked
    (replay_reader), checked against the hash as every sealed object is, read no further than the input's max_bytes, and
    handed to the call as input frames, which the in-image wrapper checks against the pin again. They are never written:
    not to inputs/, which is plaintext and which closing the engagement does not reach. A refusal names the input and
    the pin the call gave, never a byte of a capture. This is the one place in run.py that opens a call's evidence.
    """
    name = next((k for k, spec in prof.data["inputs"].items() if spec["type"] == "capture_ref"), None)
    if name is None:
        return None
    pin, cap = values[name], prof.data["inputs"][name]["max_bytes"]
    if reader is None or reader.engagement != call["engagement"]:
        return NO_CAPTURE_READER.format(engagement=call["engagement"])
    try:
        found = stored_capture(call, pin, reader)
        if found is not None:
            held[name] = reader.evidence_bytes(found[1], found[0]["record"], cap)
            return None
    except records.RecordError as exc:
        return f"input {name}: the stored capture cannot be read: {exc}"
    return f"input {name}: no finished capture call of this engagement on this call's target holds the capture {pin}"


def stored_capture(call: dict[str, Any], pin: str, reader: records.Reader) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The chain entry's data and the sealed run record of the finished tshark call of the capture lane, of this
    engagement and on this call's own target, that the audit chain vouches for and whose one capture record names `pin`,
    or None when there is none (capture_member's rule). The chain entry is matched before any record is opened; nothing
    here opens the capture itself. Raises records.RecordError."""
    _, entries = records.counted(call["engagement"])
    for entry in entries:
        data = entry.get("data")
        if entry.get("kind") != "call" or not isinstance(data, dict) or data.get("status") != "done" or data.get("evidence_sha256") != pin:
            continue
        if (data.get("lane"), data.get("tool"), data.get("target")) != (CAPTURE_LANE, CAPTURE_TOOL, call.get("target")):
            continue
        body = reader.read_record(data)
        kept = body.get("captures")
        if isinstance(kept, list) and len(kept) == 1 and isinstance(kept[0], dict) and kept[0].get("capture_sha256") == pin:
            return data, body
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


def _unreadable_detail(memory: container.MemoryRecord | None) -> list[str]:
    """The specific words for the sealed record when the memory verdict is unknown: why each source that could not be
    read could not be read. Never the public reason (a fixed phrase, memory_verdict); these name the daemon's own error
    in Knight's words for the record, as the unread path did before OOM-FC."""
    if memory is None:
        return ["the backend gave no record"]
    whys = []
    if memory.oom_killed is None and memory.why:
        whys.append(memory.why)
    if memory.counted is None and memory.count_why:
        whys.append(memory.count_why)
    return whys


def _verdict_facts(verdict: MemoryVerdict | None) -> list[str]:
    """The memory verdict's reason, to record beside a token-call exit whose own class the verdict does not change: a
    whole token (key_in_output), a stdout over its cap (output_cap) or a halt. Empty for a clean verdict or a non-token
    call (no verdict weighed), the verdict's fixed reason otherwise, so a memory kill at such an exit is not lost from the
    record though the leak or the cap keeps the class."""
    return [verdict.reason] if verdict is not None and verdict.outcome != "clean" and verdict.reason is not None else []


def _docker_own(code: int | None, started: bool | None) -> bool:
    """Whether a `docker run` exit is Docker's own failure (the daemon could not create or start the container), not the
    tool's. True for a DOCKER_EXITS code only when the container's State shows it never ran (started
    False) or could not be read (started None, today's class kept, so a tool is never guessed to have run). A container
    that started and then exited 125 to 127 by itself (a shell wrapper whose command is missing gives 127) is the tool's
    own exit, counted like any other non-zero tool exit."""
    return code in DOCKER_EXITS and started is not True


def _framed_started(capture: FramedCapture | None, code: int | None) -> bool | None:
    """Whether a framed call's own `docker run` exit of 125 to 127 is the tool's, read from the frame stream the capture
    verified. It stands in for `container.MemoryRecord.started` on a framed call and feeds
    `_docker_own` the same way the State's started does on an unwrapped one.

    On a framed call the container's process 1 is the in-image wrapper, which also exits 125, 126 or 127 for its own
    reasons (a tool it could not run gives 126 or 127, a pipe it could not make gives 125, a stdout it could not finish
    gives 125), so the container exit alone cannot tell the tool's own exit from the wrapper giving up. The frame stream
    can, and the tool cannot author it: only the wrapper's own post-tool path writes a complete member and final frame,
    or an empty member frame carrying the tool's measured exit, so either of those proves the tool ran and chose the code.
    True (the tool's own exit, counted as an unwrapped started call is) only when:
      - the stream verified whole: no error, no fault, an end frame present, its status equal to the container exit, and
        no kill in it; or
      - the stream was refused only because its one member arrived as an empty member frame measuring that same non-zero
        exit (`empty` with a typed `exit_status`); that exit reaches here as a typed number, never from the message text.
    Every other shape returns None, so the call is never flipped to a counted tool exit and keeps the class its exit
    already gives it: no stream, a cut stream, a count refusal (the wrapper declared the member and sent none), any fault,
    an end whose status differs, or an unknown shape all stay `docker` through `_docker_own`; a kill frame keeps the
    wrapper kill's own reason and failure (`WRAPPER_KILLS`), decided before the `docker` default. None off a framed docker
    exit, where this has no say. It never returns False: a container that never started wrote no stream, so None already
    keeps such a call Docker's, and the question here is only whether the stream proves the tool's own exit."""
    if capture is None or code not in DOCKER_EXITS or capture.fault is not None:
        return None
    end = capture.end
    if capture.error is None and end is not None and end.status == code and not end.kill:
        return True
    if capture.error is not None and capture.error.reason == "empty" and capture.error.exit_status == code:
        return True
    return None


def tried(prof: profile.Profile, slots: dict[str, Any]) -> list[str]:
    """The ATT&CK technique ids of one call: the technique of the one Atomic test an invoke-atomic call runs, since its
    profile's own list says what the image held when it was written, and the profile's list for any other call."""
    named = slots.get(parse.ATOMIC_TECHNIQUE_SLOT)
    return [named] if isinstance(named, str) and named else list(prof.attack)


def _failed_test_ran(prof: profile.Profile, code: int, output: bytes, slots: dict[str, Any]) -> dict[str, Any]:
    """What a failed invoke-atomic call's entry and record say of its Atomic test, under `test_ran`: True when the log
    holds the row of the test the call named with an exit code the host returned (parse.atomic_ran), False for an exit
    run.ps1 gives before it starts the test, with no output (ATOMIC_NOT_STARTED), and no key at all when neither shows,
    as for any other profile. The Joust judges a failed emulate call only when it is True (joust._test_ran).

    The log is read as a done call's is, through the sandbox. A log that cannot be read shows nothing, and it changes
    neither the call's reason nor its class: the call has failed already. A parser its sandbox stopped is named in the
    run record alone, as `test_log`, since a host under attack tests wrote what it read."""
    if prof.data.get("parser") != "invoke_atomic_v1":
        return {}
    if not output:
        return {"test_ran": False} if code in ATOMIC_NOT_STARTED else {}
    try:
        records = sandbox.parse(parsers.get("invoke_atomic_v1"), output)
    except sandbox.SandboxViolation:
        return {"test_log": "sandbox_violation"}
    except (parse.ParseError, sandbox.SandboxError):
        return {}
    shown = parse.atomic_ran(records, slots.get(parse.ATOMIC_TECHNIQUE_SLOT), slots.get(parse.ATOMIC_GUID_SLOT))
    return {"test_ran": True} if shown and code not in ATOMIC_NOT_STARTED else {}


def told_started(started: bool | None, code: int | None, extra: dict[str, Any]) -> bool | None:
    """`started` as it was given. A docker run exit (DOCKER_EXITS) from a container its own State says never started sent
    nothing, so a committed change is told so here, before its outcome is settled. In practice that is a 126 or
    a 127 at the start: of a 125 Docker leaves no container, or a State with another exit code, which memory_record does
    not read. A State that cannot say leaves the outcome unknown, and the target is to be taken as changed."""
    state = extra.get("change_outcome")
    if started is False and code in DOCKER_EXITS and isinstance(state, dict) and "started" in state:
        state["started"] = False
    return started


def _exit_reason(
    code: int, capture: FramedCapture | None, cut_caps: dict[str, int], cut_by: str | None, declared: dict[str, int],
    started: bool | None = None, tool: str | None = None, *, reads: bool = False, spoke: bool = False,
) -> tuple[str, str]:
    """Why a call whose tool exited non-zero failed, and the failure the record gives it.

    A memory kill is no longer read here: the memory verdict (memory_verdict) weighs Docker's record and the call's
    parent cgroup count and names a killed call's reason, and the caller uses that whatever the tool exited. This names
    only the exit: a framed call's stream that verified to an end whose status is the exit names the kill the wrapper
    sent, if any (WRAPPER_KILLS); a 137 with no kill is a kill the wrapper did not send. An unwrapped call has no frame
    to ask. `started` is the container's State (container.MemoryRecord.started): a docker run exit of 125 to 127 is
    Docker's own only when the container never started (Row 13). A code `tool` gives a meaning of its own
    (TOOL_EXIT_WORDS) says it, where no kill explains the exit. `reads` is true for a call that reads a stored
    recording, whose own exits of Zeek's script say what ended the run (read_exit), and `spoke` true for
    such a call that exited 0 with words on its standard error, which fails as the tool's (READ_SPOKE).
    """
    if spoke and code == 0:
        return f"tool exited with 0 ({READ_SPOKE})", "tool_exit"
    hint, failed = _exit_hint(code, capture, cut_caps, cut_by, declared, started)
    hint = hint or TOOL_EXIT_WORDS.get((tool, code), "")
    return (read_exit(code, capture) if reads else None) or f"tool exited with {code}{hint}", failed


def _exit_hint(code: int, capture: FramedCapture | None, cut_caps: dict[str, int], cut_by: str | None, declared: dict[str, int], started: bool | None = None) -> tuple[str, str]:
    """What a non-zero exit's reason adds after the code, and the failure the record gives it.

    A framed call's stream that verified to an end whose status is the exit names the kill the wrapper sent, if any
    (WRAPPER_KILLS); a 137 with no kill is a kill the wrapper did not send. An unwrapped call has no frame to ask. A
    docker run exit of 125 to 127 is Docker's own (`docker`) only when the container never started (`started` False or
    unreadable); one the tool ran and exited itself is `tool_exit`, counted.
    """
    failed = "docker" if _docker_own(code, started) else "tool_exit"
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


def say_atomic_cut(result: Result, extra: dict[str, Any]) -> None:
    """Add ATOMIC_CUT, last, to the reasons of an invoke-atomic call that committed, did not finish, and ended in none of
    run.ps1's own exits. Nothing is added where the change's outcome says
    the tool never started, or for Knight's own fault before it (failure.INFRA_FATAL). A call whose script says that its cleanup is not shown to
    have worked (ATOMIC_UNCLEAN) gets that exit's own words, where a stop, a cap or a kill was filed in their place."""
    words = TOOL_EXIT_WORDS[("invoke-atomic", result.exit_code)].strip(" ()") if result.exit_code in ATOMIC_UNCLEAN else ""
    if (words and result.call.get("tool") == "invoke-atomic" and result.status in ("failed", "halted") and "change_outcome" in extra
            and extra["change_outcome"].get("sent") is not False and result.failure_class != failure.INFRA_FATAL and not any(words in why for why in result.reasons)):
        result.reasons = [*result.reasons, words]
    if (result.call.get("tool") == "invoke-atomic" and result.status in ("failed", "halted") and "change_outcome" in extra
            and extra["change_outcome"].get("sent") is not False and result.failure_class != failure.INFRA_FATAL
            and result.exit_code not in (*ATOMIC_NOT_STARTED, *ATOMIC_ENDED) and ATOMIC_CUT not in result.reasons):
        result.reasons = [*result.reasons, ATOMIC_CUT]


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
    if "change_outcome" in extra:
        # A committed change's outcome, settled from what the call kept (changelog.outcome), in the record and the entry.
        extra["change_outcome"] = changelog.outcome(extra["change_outcome"], result.responses, result.swaps,
                                                    result.workflow_variants if result.workflows is None else result.workflows,
                                                    relay.get("refused") if isinstance(relay := extra.get("relay"), dict) else None)
    say_atomic_cut(result, extra)
    daemon = extra.get("daemon")
    unmarked = None
    if extra.get("unstopped") and isinstance(daemon, dict) and isinstance(daemon.get("name"), str) and isinstance(daemon.get("host"), str) \
            and daemons.Daemon(daemon["name"], daemon["host"]).on_knight_net:
        unmarked = mark_knight_net_spent(str(daemon.get("id")), result.call["engagement"], SPENT_UNSTOPPED.format(engagement=result.call["engagement"]))
        if unmarked:
            result.reasons = [*result.reasons, unmarked]
        # The record's cleanup text is printed just above these lines by the terminal's own cleanup lines
        # (cli._cleanup_lines, from Result.cleanup), as for a call on any daemon, so the standing lines leave it out.
        # A call that is never recorded prints it through unrecorded, which gives every line net_left_standing gives.
        result.standing = net_left_standing(daemon, None)
    unmarked = unmarked or mark_vm_spent(result, extra)
    # A place on this machine in the call's reasons or its cleanup words becomes fixed words in the record, so those
    # two hold the same text in the record and its chain entry (audit.append replaces the same
    # in every entry it writes). The record's other reason keys, such as kill_error, stopped_error, left_why and
    # gate_no_answer, keep the path, which the entry does not: the record is sealed, the report prints its reasons from
    # the entry, and no bundle carries it. The Result keeps the operator's own words, which the terminal shows.
    # A typed value that holds a secret becomes fixed words in both first, whole, so no part of it is left beside a place
    # (loot.withhold); the record's `call` keeps it, sealed.
    places = paths.machine_places()
    faults: list[str] = []
    recorded = [paths.unplaced(r, places) if isinstance(r, str) else r for r in loot.withhold(result.reasons, result.call, faults)]
    # What a refusal may not say, kept in the sealed record alone (Refusal).
    sealed = {k: v for r in result.reasons if isinstance(r, Refusal) for k, v in r.sealed.items()}
    shown_cleanup = extra.get("cleanup") or None
    if isinstance(extra.get("cleanup"), str):
        extra = {**extra, "cleanup": paths.unplaced(extra["cleanup"], places)}
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    call = {k: v for k, v in result.call.items() if k != "approval"}
    body = {
        "time": stamp,
        "status": result.status,
        "call": call,
        "reasons": recorded,
        # Only when the search for secrets raised (loot.withhold): the error's type, here and never in the chain.
        **({"search_failed": faults[0]} if faults else {}),
        **sealed,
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
        # Only an injection test adds the points it found, and only a content discovery run the paths, likewise.
        **({"injections": result.injections} if result.injections is not None else {}),
        **({"paths": result.paths} if result.paths is not None else {}),
        # Only an MCP fuzz call adds its fuzz records, likewise.
        **({"fuzz": result.fuzz} if result.fuzz is not None else {}),
        # Only an MCP call adds its call record, likewise.
        **({"tool_calls": result.tool_calls} if result.tool_calls is not None else {}),
        # Only an agent platform probe adds its platforms, likewise.
        **({"platforms": result.platforms} if result.platforms is not None else {}),
        # Only a canary-plant call adds what it planted or removed, likewise.
        **({"canary_documents": result.canary_documents} if result.canary_documents is not None else {}),
        # Only a PyRIT call adds its conversations, likewise.
        **({"pyrit_turns": result.pyrit_turns} if result.pyrit_turns is not None else {}),
        # Only an invoke-atomic call adds its logged run, likewise.
        **({"atomic_runs": result.atomic_runs} if result.atomic_runs is not None else {}),
        **({"signins": result.signins} if result.signins is not None else {}),
        **({"swaps": result.swaps} if result.swaps is not None else {}),
        **({"upgrades": result.upgrades} if result.upgrades is not None else {}),
        # Only a confirm call adds what its one request got back, likewise.
        **({"confirm_results": result.confirm_results} if result.confirm_results is not None else {}),
        **({"api_endpoints": result.api_endpoints} if result.api_endpoints is not None else {}),
        **({"disguised_pages": result.disguised_pages} if result.disguised_pages is not None else {}),
        # Only a browser call adds its exchanges, likewise.
        **({"exchanges": result.exchanges} if result.exchanges is not None else {}),
        **({"web_checks": result.web_checks} if result.web_checks is not None else {}),
        **({"workflows": result.workflows} if result.workflows is not None else {}),
        **({"workflow_variants": result.workflow_variants} if result.workflow_variants is not None else {}),
        # Only a call on an artifact adds what its tool said of it, likewise.
        **({"re_identities": result.re_identities} if result.re_identities is not None else {}),
        **({"re_functions": result.re_functions} if result.re_functions is not None else {}),
        **({"re_overviews": result.re_overviews} if result.re_overviews is not None else {}),
        **({"re_pieces": result.re_pieces} if result.re_pieces is not None else {}),
        # Only a caldera-import call adds the steps it read, likewise.
        **({"caldera_steps": result.caldera_steps} if result.caldera_steps is not None else {}),
        # Only a nuclei call adds what it matched, likewise.
        **({"nuclei_matches": result.nuclei_matches} if result.nuclei_matches is not None else {}),
        # Only a jwt_tool call adds what its wrapper reported for each request, likewise.
        **({"jwt_checks": result.jwt_checks} if result.jwt_checks is not None else {}),
        **({"jwt_keys": result.jwt_keys} if result.jwt_keys is not None else {}),
        **({"directory_paths": result.directory_paths} if result.directory_paths is not None else {}),
        # Only a sign-in walk adds what it said of each check, likewise.
        **({"sign_in_walks": result.sign_in_walks} if result.sign_in_walks is not None else {}),
        # Only a capture call adds the record of its recording, likewise.
        **({"captures": result.captures} if result.captures is not None else {}),
        # Only a call that reads a stored recording adds Zeek's rows, likewise.
        **({"traffic": result.traffic} if result.traffic is not None else {}),
        # Only a cloud-audit call adds what it read of the account, likewise.
        **({"cloud_settings": result.cloud_settings} if result.cloud_settings is not None else {}),
        **({"cloud_repositories": result.cloud_repositories} if result.cloud_repositories is not None else {}),
        **({"cluster_controls": result.cluster_controls} if result.cluster_controls is not None else {}),
        # Only an nmap scan whose scripts said something adds what they said, likewise.
        **({"script_results": result.script_results} if result.script_results is not None else {}),
        **({"kept_output": result.kept_output} if result.kept_output is not None else {}),
        **({"grpc_api": result.grpc_api} if result.grpc_api is not None else {}),
        # Only a failure whose full text quotes the tool's output keeps that text, here and never in the chain.
        **({"detail": result.detail} if result.detail else {}),
        # The daemon the call asked before its claim, or None for a call refused before that.
        "daemon": None,
        # The chain entry of the call's commit, written once its guard is up and before its tool, or None for a call refused before that.
        "start_entry": None,
        # The address the call's guard gave the tool, and the call's ATT&CK ids (tried), or None for a call refused before
        # each is known; the call's chain entry holds the same two keys (_record_call). The address is None too for a
        # committed call whose guard's address could not be read, and its call_started entry's `source.reason` says why.
        "source_address": None,
        "attack_ids": None,
        **extra,
    }
    path, record_sha256 = records.write_run_record(result.call["engagement"], result.call["run_id"], record_name(stamp, result.call["tool"], result.status), (json.dumps(body, indent=2, sort_keys=True) + "\n").encode())
    result.cleanup = shown_cleanup
    try:
        _record_call(result, extra, path, record_sha256)
    except audit.AuditError as exc:
        raise audit.AuditError(unrecorded(result.call["engagement"], extra, path, exc, may_run, unmarked=unmarked is not None,
                                          reasons=result.reasons)) from exc
    # Only once the chain holds the outcome, since the settle reads it there.
    result.start_entry = extra["start_entry"] if type(extra.get("start_entry")) is int else None
    result.unstopped = extra.get("unstopped") is True and result.start_entry is not None
    return path


# Why a call is refused when the audit chain records its approval's nonce as spent: one wording, the commit's.
already_spent = commit.already_spent


def pause_refusal(engagement: str, run_id: str, public_key: Path | None, verified_scope: dict[str, Any] | None = None) -> tuple[str, bool, str] | None:
    """Why a call of `run_id` is refused because a pause outlived the process that wrote it, or None when nothing holds it.

    The second value is True when the refusal only follows a pause, and False when the verified chain could not be
    read; the third is the refusal's class, `policy` unless the chain's lock stayed held (`infra_transient`). Both lanes ask this before anything else reads the chain: run.execute and osint.execute. Without the
    operator's key no acknowledgement counts, so a paused run id stays refused (audit.paused), and none counts without the
    passkey `verified_scope`, the scope in force, asks for (audit.touched).
    """
    return pause_check(engagement, run_id, public_key, verified_scope)[0]


def pause_check(engagement: str, run_id: str, public_key: Path | None, verified_scope: dict[str, Any] | None = None) -> tuple[tuple[str, bool, str] | None, int]:
    """pause_refusal's answer, and the call's stop generation: the `halt` entries in the chain it read (commit.halts).

    run.execute hands the count to its commit, which refuses when a halt landed after it, lifted or not. The count is
    0 when the chain could not be read, and then the call is refused anyway.
    """
    try:
        chain = audit.entries(engagement)
        pause = audit.paused(chain, run_id, public_key, verified_scope=verified_scope)
    except (audit.AuditError, UnicodeDecodeError) as exc:
        return (f"the audit chain does not verify, so whether run {run_id} is paused cannot be checked: {exc}", False, failure.of_error(exc, failure.POLICY)), 0
    if pause is None:
        # A halt only the chain shows is a stop this call follows, never a refusal of its own, so nothing counts it toward
        # a pause. Where the file stands the gate gives the halt's reason. The commit asks once more, under the lock.
        unanswered = None if audit.halted(engagement) else audit.standing(chain, public_key, verified_scope)
        return (None if unanswered is None else (unanswered, True, failure.POLICY)), commit.halts(chain)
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


def refusal_unwritten(exc: Exception) -> str:
    """The reason a refusal at a decoy carries when its record or its entry could not be written: the audit chain's own
    words, or the type name alone of any other exception, whose text can quote what a target wrote."""
    return str(exc) if isinstance(exc, audit.AuditError) else f"the refusal could not be recorded: {type(exc).__name__}"


def record_refusal(result: Result, extra: dict[str, Any], may_run: list[str], at_decoy: Callable[[], None] | None) -> Result:
    """Write a refused call's record and return the call. At a flagged decoy `at_decoy` is called first, so the lane
    stops before anything waits for the chain's lock. It returns once the kill is over, and until then this call keeps
    its target's place: another lane's call to the same target waits, for minutes when a daemon stalls.

    With a dispatcher behind the call (`at_decoy`), two refusals are returned even when they cannot be written, saying
    so, since the run acts on them: one at a decoy, which stops its lane, and one a target caused, which counts toward
    the pause (dispatch.pause_if_due). An error raised here would take that with it."""
    if result.stop_lane and at_decoy is not None:
        at_decoy()
    try:
        result.record = write_record(result, extra, may_run)
    except Exception as exc:  # noqa: BLE001 - raised again unless the run acts on the refusal, written or not
        if at_decoy is None or not (result.stop_lane or result.failure_class == failure.TARGET_CAUSED):
            raise
        result.reasons = [*result.reasons, refusal_unwritten(exc)]
    return result


# The most techniques an import's chain entry names. An operation of a real plan names a few dozen, and the server gives the ids.
IMPORTED_MAX = 512


def imported_steps(call: dict[str, Any], steps: list[dict[str, Any]] | None) -> dict[str, Any] | None:
    """None for any call but a caldera-import that read steps. What the call entry of a finished one says of the steps it read, so the score
    needs the chain alone: the operation the call named, the basis word derived, since all of it is Caldera's word, how many
    steps there were, and for each technique how many and how many of those Caldera reports as a success (status 0). `unnamed`
    counts the steps with no technique id, and `left_out` the techniques past IMPORTED_MAX. No host and no name a server gave."""
    if steps is None or (call.get("lane"), call.get("tool")) != profile.CALDERA_TOOL:
        return None
    counts: dict[str, list[int]] = {}
    for step in steps:
        if step["technique"] is not None:
            row = counts.setdefault(step["technique"], [0, 0])
            row[0] += 1
            row[1] += step["status"] == 0
    kept = sorted(counts)[:IMPORTED_MAX]
    return {"operation": call["inputs"]["operation"], "basis": "derived", "steps": len(steps), "unnamed": sum(step["technique"] is None for step in steps),
            "left_out": len(counts) - len(kept), "techniques": [{"technique": t, "steps": counts[t][0], "succeeded": counts[t][1]} for t in kept]}


def _record_call(result: Result, extra: dict[str, Any], path: Path, record_sha256: str) -> None:
    start = extra.get("start_entry")
    # A target or a profile typed with a secret in it is refused before anything starts, and its entry withholds it as the
    # reasons do. A call that started names a target of the scope, which stands as it is.
    named = {field: loot.entry_text(result.call, field) if result.status in ("refused", "halted") and type(start) is not int
             else result.call.get(field) for field in ("target", "profile")}
    audit.append(
        result.call["engagement"],
        "call",
        {
            "call_id": extra.get("call_id"),
            "status": result.status,
            "run_id": result.call["run_id"],
            "lane": result.call["lane"],
            "tool": result.call["tool"],
            "profile": named["profile"],
            **{field: named.get(field, value) for field, value in commit.subject(result.call).items()},
            # Only a cloud-audit call's entry names what it asked to read and with which account, as its start entry does
            # (commit.entry_data): its target is the provider's one host, and a refused call has no start entry.
            **(cloud_named(result.call) if result.call["lane"] == "cloud-audit" else {}),
            "resolved_address": result.call.get("resolved_address"),
            "source_address": extra.get("source_address"),
            "args_sha256": result.call.get("args_sha256"),
            "reasons": loot.withhold(result.reasons, result.call),
            "evidence_sha256": result.evidence_sha256,
            "record": path.name,
            "record_sha256": record_sha256,
            "rootful_override": extra.get("rootful_override", False),
            # Only a call on knight-net carries the basis it ran on, so every other call's entry keeps its shape.
            **({"isolation_basis": extra["isolation_basis"]} if extra.get("isolation_basis") else {}),
            # Only a call given the notebook whose tool started says what note it took (note_take) and what came of its
            # own (write_kept): hashes and lengths, or the word for why none was given or kept. Never a note's text.
            **({k: extra[k] for k in ("note_in_sha256", "note_in_length", "note_in_dropped", "note_out_sha256", "note_out_length",
                                      "note_dropped") if k in extra}),
            # Only a call whose commit carried a change says what came of it (changelog.outcome).
            **({"change_outcome": extra["change_outcome"]} if "change_outcome" in extra else {}),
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
            # A suggest call's prompt digest and technique words (suggest_prompt), so the report names its prompt.
            **({"prompt_sha256": extra["prompt_sha256"], "techniques": extra["techniques"]} if extra.get("prompt_sha256") else {}),
            # Only a call that names a brief carries its line's digest (brief_digest), so every other entry keeps its shape.
            **({"brief_sha256": extra["brief_sha256"]} if extra.get("brief_sha256") else {}),
            # Only a call whose name Knight would not look up carries it, so every other entry keeps its shape.
            **({"lookup_refused": True} if extra.get("lookup_refused") else {}),
            # Only a decoy refusal the gate gave no answer about carries why its decision is absent (gate.Decision.no_answer).
            **({"gate_no_answer": extra["gate_no_answer"]} if extra.get("gate_no_answer") else {}),
            # Only a replay carries the finding it resends and the hash of the request built for it (findings.request).
            **({"replay_of": result.call["replay_of"]} if result.call.get("replay_of") else {}),
            # Only a canary-plant plant that started carries what it planted and where (the endpoint and canary entry
            # ids, the document id and the marker's SHA-256 once its record holds one), and only a remove that started
            # the plant it deletes (its call id, its start entry, the document id, the port and the tool's status word
            # once its record holds one), so every other entry keeps its shape. A plant names no remove: none exists
            # when its entry is written.
            **({"plants": extra["plants"]} if extra.get("plants") else {}),
            **({"removes": extra["removes"]} if extra.get("removes") else {}),
            # Only a sign-in call carries its account and the key id of its sealed password.
            **{key: extra[key] for key in ACCOUNT_ENTRY if key in extra},
            # Only a call whose kill or guard removal its daemon did not confirm: its start stays open (audit.open_starts).
            **({"unstopped": True} if extra.get("unstopped") else {}),
            # Only a started call that spends the knight-re instance it ran on whatever its end (vmstamp.chain_refusal).
            **({vmstamp.SPENDS_KEY: extra[vmstamp.SPENDS_KEY]} if extra.get(vmstamp.SPENDS_KEY) and type(start) is int else {}),
            # Only a finished tool whose guard removal was not confirmed: why, beside its kept output.
            **({"cleanup": extra["cleanup"]} if extra.get("cleanup") else {}),
            # Only a call refused as untested in a family it has no path or profile for carries it (ipv6_path_refusal).
            **({"family_untested": True} if extra.get("family_untested") else {}),
            # Only a call Knight itself keeps in the lab carries it (NET_OFF_LAB_OWN).
            **({"off_lab_refused": True} if extra.get("off_lab_refused") else {}),
            # Only a call the run's own stop killed carries its cause (proof_stale), so every other entry keeps its shape.
            **({"cause": extra["cause"]} if extra.get("cause") else {}),
            # Only a call that did not run or did not finish carries it, so every `done` entry keeps its shape.
            **({"failure_class": result.failure_class} if result.failure_class else {}),
            # Only a failed invoke-atomic call whose exit or log says whether its test ran carries it (_failed_test_ran).
            **({"test_ran": extra["test_ran"]} if "test_ran" in extra else {}),
            # Only an import that read an operation's steps says what they name, in counts (imported_steps).
            **({"imported": told} if result.status == "done" and (told := imported_steps(result.call, result.caldera_steps)) is not None else {}),
            # Only a failure with a code of its own carries it beside the fixed reason; a code in DETAIL_CODES also says
            # the full text stays in the sealed run record.
            **({"reason_code": result.reason_code} if result.reason_code else {}),
            # Only a proxied call whose proxy ran carries what it said, counts and hashes alone (proxy_facts): the run
            # record keeps it as `proxy`, beside the guard's own `egress`, so every unproxied entry keeps its shape.
            **({"egress": extra["proxy"]} if extra.get("proxy") else {}),
            # Only a browser map whose relay ran carries what it said: its fixed words, counts and hashes, and that its
            # guard's count was unread, never why, which the sealed record alone keeps (relay_facts, relay_entry).
            **({"relay": relay_entry(extra["relay"])} if extra.get("relay") else {}),
            # Only a plain browse carries its guard's counts beside the number of requests its record holds,
            # never why a count was unread, which the sealed record alone keeps (browse_guard_entry).
            **({"browse_guard": browse_guard_entry(extra["browse_guard"], result.exchanges)} if extra.get("browse_guard") else {}),
            # Only a finished call that did not do all it was asked carries where it stopped, so none reads as whole.
            **({"partial": result.partial} if result.partial is not None else {}),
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


def _server_host_matches(host: Any, address: Any) -> bool:
    """Whether the inspect server's host, the tool's own word keyed into its output, is the call's approved address,
    compared as plain IP addresses the way `findings._mcp_keyed_to_origin` does: version sensitive, so an IPv4-mapped
    IPv6 form (`::ffff:10.0.0.5`) is not the IPv4 it carries. Equal plain addresses have equal `naming._ip` too, so a
    host this accepts `graph._server` accepts; a 6to4, NAT64, IPv4-mapped or IPv4-compatible form that `same_address`
    would fold is refused here, so it is never filed done to wedge a graph build or read not judged by findings. A
    non-string, a non-IP or an IPv6 zone (free text in the address) is no match."""
    try:
        return ipaddress.ip_address(str(host)) == ipaddress.ip_address(str(address))
    except ValueError:
        return False


def foreign_addresses(records: list[dict[str, Any]], approved: str | None) -> list[str]:
    """Addresses parsed records name other than the one the gate approved, sorted; empty when all match. With none
    approved, for a call on an artifact, any address a record names is foreign."""
    return sorted({str(r.get("address")) for r in records if "address" in r and not same_address(r.get("address"), approved)})


def foreign_origins(records: list[dict[str, Any]], target: str, approved: str, origin: dict[str, Any]) -> list[str]:
    """Origins the records name (a ZAP alert's or a browser exchange's own scheme, host and port, or url_origins of an injection point or a path) other than the call's own, sorted; empty when all match.

    The call's own origin is its target or the address the gate approved, on the scheme and port its typed inputs gave.
    """
    name = gate_canonical(target)
    out = set()
    for r in records:
        host_ok = str(r.get("host")) == name or same_address(r.get("host"), approved)
        if not host_ok or (r.get("scheme"), r.get("port")) != (origin.get("scheme"), origin.get("port")):
            out.add(f"{r.get('scheme')}://{r.get('host')}:{r.get('port')}")
    return sorted(out)


def url_origins(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The origin each record's `url` names, as foreign_origins reads it: its scheme, host and port, in record order.

    The port is the scheme's default (443 for https, 80 otherwise) when the URL names none. A URL that is missing, is
    not text or does not split, one with no host, and one whose host could read two ways (a user name or password
    before it, or a backslash in its authority, which some clients read as a slash) names no origin: its host is None,
    so foreign_origins counts it as another one. The URL is the target's word, so nothing here trusts it further.
    """
    out: list[dict[str, Any]] = []
    for r in records:
        url = r.get("url")
        origin: dict[str, Any] = {"scheme": None, "host": None, "port": None}
        try:
            parts = urlsplit(url) if isinstance(url, str) else None
            port = parts.port if parts is not None else None
        except ValueError:
            parts = None
        if parts is not None and parts.hostname and parts.username is None and parts.password is None and "\\" not in parts.netloc:
            scheme = parts.scheme.lower()
            origin = {"scheme": scheme, "host": parts.hostname, "port": port if port is not None else (443 if scheme == "https" else 80)}
        out.append(origin)
    return out


def contact_possible(record: dict[str, Any]) -> bool:
    """Whether a packet from the far side could have caused a parsed exchange. This is the one place that decides it.

    No contact is one exact shape: Playwright's no-response status (status_other at parse.HAR_NO_REPLY, no status and
    no status_unread), no response header, no media type, no body and no Location, and a failure word of
    parse.HAR_NO_CONTACT, which no far-side packet can cause. A bare 1xx status line then a close, a refusal, an empty
    reply, a reset or a TLS error leave the same status and empty fields, so the failure word is what tells them apart
    (egress-evidence/status-residual, Step 0b). Every other shape, a key missing included, is contact, so a doubt is
    contact. A refusal on loopback is a refusal like any other: the capture names no address for a failed request.
    A body past parse.BODY_HASH_MAX leaves no sign in the record, no hash and no length, so beside the no-response
    status it reads as no body. An honest browser writes that status only when no response head came, and then there
    is no body; only a forged capture can pair them, and a forged capture can write the no-contact shape anyway
    (known-gaps.md, the row on a silent connection off the origin).
    """
    other = record.get("status_other")
    no_contact = (
        type(other) is int and other == parse.HAR_NO_REPLY
        and "status" in record and record["status"] is None
        and "status_unread" in record and record["status_unread"] is None
        and record.get("response_headers") == []
        and all(k in record and record[k] is None for k in ("mime", "body_sha256", "body_bytes", "location"))
        and type(record.get(parse.HAR_FAILURE_KEY)) is str and record[parse.HAR_FAILURE_KEY] in parse.HAR_NO_CONTACT
    )
    return not no_contact


def record_egress(prof: profile.Profile, guarded_to: dict[str, Any]) -> dict[str, Any]:
    """What the run record says of what the tool's container may reach, as `egress`. A call that reads a stored recording
    has no network at all, and its record says so (NO_NETWORK_EGRESS): a missing `egress` could be read
    as "not known". The sensor's own capture runs on its host's network, which no guard holds, and writes none."""
    if profile.records_traffic(prof.data):
        return {}
    return {"egress": dict(NO_NETWORK_EGRESS) if profile.reads_recording(prof.data) else guarded_to}


def _road(prof: profile.Profile, network: str, address: str, port: int | None, guard_image: str | None,
          until: datetime) -> tuple[dict[str, Any], dict[str, Any]]:
    """What the tool's container may reach, as the run record's `egress` says it, and the mode, the guard's image and the
    guard's end its isolation takes. A profile with `network: none` runs with no network
    and no guard: its target was resolved, screened and gated as any other's, and its container is handed no address to
    reach. Kept here, apart from _execute, so _execute stays within its recorded length."""
    if prof.no_network:
        return dict(NO_NETWORK_EGRESS), {"mode": container.NONE, "guard_image": None, "until": None}
    return {"network": network, "allowed": address, "port": port}, {"mode": container.GUARDED, "guard_image": guard_image, "until": until}


def workflow_stop(records: Sequence[dict[str, Any]], asked: Any) -> dict[str, Any] | None:
    """Where a signed-in workflow stopped, for its chain entry's `partial`, or None when every step ran. `asked` is the call's
    own steps: records of another number of steps leave it unknown, and an unknown end is never taken as whole, as in
    browse_note. Of a variant's two runs the full one alone counts: a second run that cannot go on without the step left
    out is what the call was made to see (verify/workflow.py)."""
    steps = [r for r in records if r.get("kind") == "step" and r.get("run", "full") == "full"]
    ran = sum(r.get("ran") is True for r in steps)
    of = len(asked) if isinstance(asked, list) else 0
    if len(steps) != of:
        return {"step": None, "of": of}
    return {"step": ran + 1, "of": of} if ran < of else None


def _file_pages(result: Result, extra: dict[str, Any], records: Sequence[dict[str, Any]], named: Any, field: str, asked: Any) -> None:
    """File a map's, a disguised crawl's, a signed-in workflow map's or a gRPC listing's records under their own field of the
    result, the others none, with how each sign-in of the call fared noted for its closing entry (noted_sign_ins). A workflow's records are
    held to `asked`, the call's steps (workflow_stop)."""
    noted_sign_ins(extra, records)
    result.partial = workflow_stop(records, asked) if field in ("workflows", "workflow_variants") else None
    result.requests_open = (extra.get("flow") or {}).get("pending") or 0
    result.api_endpoints, result.disguised_pages, result.workflows, result.workflow_variants, result.grpc_api = (
        named if field == f else None for f in ("api_endpoints", "disguised_pages", "workflows", "workflow_variants", "grpc_api"))


def browse_note(told: Any, asked: Any) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """How far a browse got, for its record's `browse`, and where it stopped, for its chain entry's `partial`, or None
    when every step ran. `told` is what the browser said in its capture and `asked` the call's own steps: a capture that
    says nothing, or speaks of another number of steps, leaves it unknown, and an unknown end is never taken as whole."""
    steps = len(asked) if isinstance(asked, list) else 0
    if not isinstance(told, dict) or told.get("steps") != steps:
        return {"steps": steps, "steps_run": None, "why": None, "pending": None, "network_changed": None}, {"step": None, "of": steps}
    return dict(told), None if told["steps_run"] == steps else {"step": told["steps_run"] + 1, "of": steps}


def _file_exchanges(result: Result, extra: dict[str, Any], records: list[dict[str, Any]], named: list[dict[str, Any]], values: dict[str, Any],
                    call: dict[str, Any], address: str) -> None:
    """The exchanges arm of _execute, which files a browser capture's records (playwright_har_v1) into `result` and
    `extra`: kept here, apart from the branch chain, so _execute stays within its recorded length."""
    # A browser's requests, each on the call's origin or not. browse.py aborts
    # a request off the origin and the egress guard drops any it let past, so one off the origin that got a
    # reply means a wall did not hold, and nothing from the capture speaks for the target. One off the origin
    # counts as a reply unless no packet from the far side could have caused it (`contact_possible`, the one
    # place that decides it). Such a one, a request browse.py aborted, a name that did not resolve or one
    # still pending at the page's end, is dropped and counted in the record. A status of 0 or 999, a
    # refusal, an empty reply and a doubt each fail the call. The words say a reply could have caused the
    # entry, never that one came: an abort with no packet from the far side fails the call too.
    origin = {"scheme": values.get("scheme"), "port": values.get("port")}
    extra["origin"] = origin
    offsite = [bool(foreign_origins([r], call["target"], address, origin)) for r in records]
    answered = foreign_origins([r for r, off in zip(records, offsite, strict=True) if off and contact_possible(r)], call["target"], address, origin)
    if answered:
        result.status = "failed"
        extra["failure"] = "parser"
        result.failure_class = failure.TARGET_CAUSED
        one = len(answered) == 1
        shows = "the browser's capture shows " + ("a request" if one else "requests")
        result.reasons = [f"{shows} to {counted(len(answered), 'origin', 'origins')} the gate did not approve for this call "
                          f"that a reply could have caused; nothing from {'it' if one else 'them'} is used"]
        result.detail = [f"{shows} to {', '.join(answered)}, {'an origin' if one else 'origins'} the gate did not approve for "
                         f"this call, that a reply could have caused; nothing from {'it' if one else 'them'} is used"]
        result.reason_code = FOREIGN_ORIGINS
    else:
        extra["exchanges_dropped"] = sum(offsite)
        extra["browse"], result.partial = browse_note(extra.get("browse"), (call.get("inputs") or {}).get("steps"))
        result.requests_open = extra["browse"].get("pending") or 0
        result.exchanges = [n for n, off in zip(named, offsite, strict=True) if not off]


def counted(n: int, one: str, many: str) -> str:
    """`n` and the noun for it: "1 address", "2 addresses"."""
    return f"{n} {one if n == 1 else many}"


def replayed_otherwise(records: list[dict[str, Any]], expected: str | None, control: str | None = None) -> list[int]:
    """The sends whose request hash differs from the hash of the request the harness built, in order; empty when none differs.

    A control send is held to `control`, the hash of the control request the harness built, and is named whenever
    the call built none. A send that wrote no whole request carries no hash and is not compared, and nothing is
    compared while the harness has built no request of its own (expected is None). Lines with no hash are held to the
    call by replay_miscount.
    """
    if expected is None:
        return []
    return [int(r["send"]) for r in records
            if r.get("request_sha256") is not None and r["request_sha256"] != (control if r.get("control") is True else expected)]


def replay_miscount(records: list[dict[str, Any]], sends: int, controls: int) -> str | None:
    """Why the replay tool's lines are not the ones the call was built for, or None when they are.

    A call is built for `sends` payload sends and `controls` control sends (replay_request builds a control exactly
    when controls is 1), so a payload line count other than sends, or a control line count other than controls, a
    control line on a call that built none included, fails the call whatever hash each line carries.
    """
    held = sum(1 for r in records if r.get("control") is True)
    payload = len(records) - held
    if (payload, held) == (sends, controls):
        return None
    return (f"the replay tool printed {counted(payload, 'reply', 'replies')} and {counted(held, 'control reply', 'control replies')}, "
            f"and this call was built for {counted(sends, 'send', 'sends')} and {counted(controls, 'control send', 'control sends')}; "
            "nothing from it is used")


def burst_unsent(records: list[dict[str, Any]]) -> bool:
    """Whether a race call's lines say its tool sent no copy because the read of the action's uses before the burst gave
    no count: every copy carries uses_before null and no request hash, as replay.py prints them then
    (USES_UNSENT there). A burst with no read carries no uses_before, and one that read a count went out."""
    return bool(records) and all("uses_before" in r and r["uses_before"] is None and r.get("request_sha256") is None for r in records)


def unsent_failed(result: Result, extra: dict[str, Any]) -> None:
    """Fail a race call whose tool sent no copy (burst_unsent) in USES_UNREAD's words, the class tool, and settle its
    committed change's outcome as nothing sent: the change's request never went out, so its state reads as one whose tool
    never started (changelog.outcome), no copy sent and no status. A settled outcome is kept when the record is written."""
    result.status, result.reasons, result.reason_code, extra["failure"], result.failure_class = (
        "failed", [USES_UNREAD_REASON], USES_UNREAD, "tool_exit", failure.TOOL)
    if "change_outcome" in extra:
        extra["change_outcome"] = changelog.outcome({**extra["change_outcome"], "started": False}, None)


def bursts(prof: profile.Profile, values: dict[str, Any]) -> bool:
    """Whether a call sends its copies at once: a state profile whose sends input is above 1, the race profile, which
    profile.validate holds to BURST_FLAG and 2 to 10 copies."""
    copies = values.get("sends")
    return prof.replay_methods == "state" and type(copies) is int and copies > 1


def burst_way(copies: int, share: int, rate: int) -> str:
    """The way out burst_refusal names for a burst above its share at a per_target above 1: fewer copies, per_target 1,
    or both, each named only where it lets the burst through.
    Per_target 1 helps a burst of at most `rate` copies alone, and no burst of 2 copies fits a rate of 1."""
    if share > 1:
        return f"ask for {share} copies or fewer" + (", or run with per_target 1" if copies <= rate else "")
    if copies <= rate:
        return "no burst of 2 copies fits that share, so run with per_target 1"
    if rate > 1:
        return f"no burst of 2 copies fits that share, so run with per_target 1 and ask for {rate} copies or fewer"
    return "no burst of 2 copies fits that share or the scope's whole rate"


def burst_refusal(prof: profile.Profile, values: dict[str, Any], rate: int, *, per_target: int) -> str | None:
    """Why a race call's burst is refused before the gate, or None.

    A burst's copies leave within milliseconds, so they are that many requests to one target in one second. The run
    lets `per_target` calls run at one target name together (the dispatcher and knightd), and a name may hold more than
    one address, each with its own slot, so a burst may send the signed scope's limits.requests_per_second_per_target
    divided by `per_target`: at a `per_target` of 2 or more two bursts of one run at one target stay within the rate
    together, while at 1 each may take the whole rate and two in one second can reach twice it. A
    `per_target` above half the rate leaves no burst a share, so every burst is
    refused. The rate slot itself is not divided: every paced tool's argument hash stays that of per_target 1. Its
    limit, the uses the action allows, must be below its copies, or no count of successes could show a race. Every
    other call returns None here.
    """
    if not bursts(prof, values):
        return None
    copies, share = values["sends"], rate // per_target
    if copies > share and per_target == 1:
        return (f"this race call sends {copies} copies at once, more than the {counted(rate, 'request', 'requests')} a second the "
                f"signed scope allows to one target (limits.requests_per_second_per_target); ask for {rate} copies or fewer")
    if copies > share:
        return (f"this race call sends {copies} copies at once, more than {share}, its share of the {counted(rate, 'request', 'requests')} "
                f"a second the signed scope allows to one target (limits.requests_per_second_per_target): per_target {per_target} lets "
                f"{per_target} calls run at one target together, so a burst may send the rate divided by per_target; "
                f"{burst_way(copies, share, rate)}")
    limit = values.get("limit")
    if type(limit) is not int or limit >= copies:
        return (f"this race call allows {limit} uses and sends {copies} copies, so no count of successes could show a race; "
                "its limit must be below its copies")
    return None


def burst_held(called: tuple[profile.Profile, dict[str, Any]], rate: int, per_target: int) -> tuple[profile.Profile, dict[str, Any]]:
    """The profile as a call runs it and the call's checked values (profile.Profile.as_called), handed back as given;
    raises ProfileError in burst_refusal's words for a race call whose burst the signed scope's rate, shared by
    `per_target`, or its own limit refuses. _execute reads the profile as called through it, before
    anything else is read for the call, so the check takes no line of that long function of its own."""
    prof, values = called
    if (burst := burst_refusal(prof, values, rate, per_target=per_target)) is not None:
        raise profile.ProfileError(burst)
    return prof, values


# smugglex pauses between two payloads of one check alone and sends up to 28 requests in a row (scanner.rs of 0.4.0), so its image
# speaks through Knight's pipe, which waits the same time before each request (containers/smugglex/tlspipe.py). The most requests a
# call sends, for each payload count: four checks of a baseline, a probe, eight at the end and up to nine for each payload, and the
# image's own looks at the page (smuggle.py LOOKS); and the seconds after which the image stops itself (WALL_SECONDS).
SMUGGLEX_LOOKS, SMUGGLEX_WALL_SECONDS = 66, 3600


def smugglex_requests(payloads: int) -> int:
    return 4 * (10 + 9 * payloads) + SMUGGLEX_LOOKS


def smugglex_every(rate: int, per_target: int) -> int:
    """The least milliseconds between two requests of one call: the signed scope's rate divided by the run's `per_target`, the calls a
    run lets go at one target together, as a race call's burst takes it (burst_refusal, D1 A). A share under one a second is a wait
    of more than a second."""
    return -(-1000 * per_target // rate)


def smugglex_slots(prof: profile.Profile, rate: int, per_target: int) -> dict[str, str]:
    """The one slot of a smugglex call, filled after the hash as a disguised crawl's rate is, or none for another profile."""
    return {profile.SMUGGLEX_EVERY_SLOT: str(smugglex_every(rate, per_target))} if prof.data.get("tool") == "smugglex" else {}


def smugglex_held(called: tuple[profile.Profile, dict[str, Any]], rate: int, per_target: int) -> tuple[profile.Profile, dict[str, Any]]:
    """What the profile as called and its checked inputs say, handed on, or a refusal for a smugglex call that at its share of the signed
    rate could send for longer than its image runs. It reckons the waits alone: a call close to that limit against a slow target is still
    cut by the image's own clock, and its record says so."""
    prof, values = called
    if prof.data.get("tool") != "smugglex":
        return called
    every, payloads = smugglex_every(rate, per_target), values["max_payloads"]
    if smugglex_requests(payloads) * every <= SMUGGLEX_WALL_SECONDS * 1000:
        return called
    fits = ((SMUGGLEX_WALL_SECONDS * 1000 // every - SMUGGLEX_LOOKS) // 4 - 10) // 9
    ways = [*([f"ask for {fits} payloads or fewer"] if fits >= 1 else []), *(["run with per_target 1"] if per_target > 1 else [])]
    raise profile.ProfileError(
        f"this smugglex call can send {smugglex_requests(payloads)} requests, one every {every} ms at its share of the signed scope's rate "
        f"(limits.requests_per_second_per_target), and its time ends after {SMUGGLEX_WALL_SECONDS} seconds; " + (", or ".join(ways) or "it needs a higher signed rate"))


def planned_as(engagement: str, ref: dict[str, Any]) -> dict[str, bool]:
    """The gate input's marks for a call that names the plan `ref` (decision.plan_ref): `planned`, and `actor_step` when the
    audit chain records that plan as made from an adversary profile (its inputs hold an `emulation` node), so the gate
    holds its exploit class calls to a signature of their own. A chain that does not
    read, a plan no entry records and a record whose inputs do not read each count as a profile's, the stricter side:
    the mark is read once, before the first gate ask, and a plan recorded after that could still meet the claim. _execute sets both marks through this one
    call, so the second takes no line of that long function (scripts/long-functions.txt)."""
    try:
        entry = decision.plan_entry(audit.entries(engagement), ref["sha256"])
    except (audit.AuditError, OSError, UnicodeDecodeError):
        return {"planned": True, "actor_step": True}
    inputs = entry["data"].get("inputs") if entry is not None else None
    if isinstance(inputs, dict) and "emulation" not in inputs:
        return {"planned": True}
    return {"planned": True, "actor_step": True}


def replays(prof: profile.Profile) -> bool:
    """Whether the profile has a finding input, so a call to it reads the finding from the engagement's sealed evidence."""
    return any(spec["type"] == "finding" for spec in prof.data["inputs"].values())


def maps_scripts(prof: profile.Profile) -> bool:
    """Whether the profile's command line names {api_map.scripts} (profile.API_MAP_SLOT), so a call to it reads its
    script list from crawl records in the engagement's sealed evidence (api_map_scripts)."""
    slot = "{" + profile.API_MAP_SLOT + "}"
    return any(slot in template for template in prof.data["argv_by_profile"].values())


def maps_pages(prof: profile.Profile) -> bool:
    """Whether the profile's command line names {api_map.pages} (profile.API_MAP_PAGES_SLOT), so a call to it reads its
    page list from crawl records in the engagement's sealed evidence (api_map_pages): profile.maps_pages, the one
    reading every backend asks too (container.check_relay)."""
    return profile.maps_pages(prof)


def maps_origin(prof: profile.Profile) -> bool:
    """Whether a call to the profile reads a script or page list from the engagement's sealed crawl records, and so
    needs the reader the run's command unlocked (maps_scripts, maps_pages)."""
    return maps_scripts(prof) or maps_pages(prof)


def reads_capture(prof: profile.Profile) -> bool:
    """Whether the profile takes a capture_ref input, so a call to it reads a stored capture (capture_member)."""
    return profile.reads_recording(prof.data)


def reads_sealed(prof: profile.Profile) -> bool:
    """Whether a call to the profile reads the engagement's sealed evidence, so its run needs an unlocked reader
    (replay_reader): a replay's finding, the API mapper's script or page list, a stored capture, or an artifact."""
    return replays(prof) or maps_origin(prof) or reads_capture(prof) or prof.artifact_input is not None


def no_reader(prof: profile.Profile) -> str:
    """The words for a call to a profile that reads sealed evidence (reads_sealed) in a run with no unlocked reader."""
    if prof.artifact_input is not None:
        return NO_ARTIFACT_READER
    return NO_READER if replays(prof) else NO_MAP_READER if maps_origin(prof) else NO_CAPTURE_READER


def replay_reader(calls: list[dict[str, Any]], engagement: str) -> records.Reader | None:
    """The engagement's reader, unlocked now, when any of `calls` reads sealed evidence (reads_sealed): one that replays
    a finding, maps an origin's scripts or pages (maps_origin), reads a stored capture or reads an artifact; None when none does.

    The run loop never asks for a passphrase (decision 0022), so the command that runs such calls unwraps the root
    here, once, before its first call, and hands the reader to every call. A call whose profile does not load is left
    to execute, which refuses it. records.RecordError says why the key is unavailable.
    """
    for call in calls:
        try:
            prof = profile.load(call["lane"], call["tool"], catalog_profile=call.get("profile") or None)
        except (KeyError, TypeError, profile.ProfileError):
            continue
        if reads_sealed(prof) or prof.artifact_input is not None:
            return records.open(engagement).unlock()
    return None


# The send profile, the one profile whose replay_methods is state, is not proxied either, so it has no
# trust source for an https certificate and is refused an https origin as replay.active is, before the call connects.
NO_HTTPS_SEND = ("replay.send has no trust source for an https certificate, so Knight refuses an https origin for it before the call connects; "
                 "a state-changing request to an https origin is not sent until replay.send has a trust source")
STATE_WITHOUT_DATA_CHANGE = ("replay.send changes data on its target, and the catalog row bound for this call names no data_change effect, "
                             "so the gate's signed-only rule would not hold it; the call is refused")


def send_body(prof: profile.Profile, values: dict[str, Any]) -> bytes:
    """The request body a state-changing replay sends: the bytes of the input member its one sha256 input pins, read and
    held to the pin and to the input's cap as every member is (check_input_members). ProfileError says why there is none."""
    held: dict[str, bytes] = {}
    refused = check_input_members(prof, values, held)
    if refused is not None:
        raise profile.ProfileError(refused)
    (body,) = held.values()
    return body


def replay_request(call: dict[str, Any], prof: profile.Profile, values: dict[str, Any], port: int | None,
                   reader: records.Reader | None = None, *, public_key: Path | None = None, verified_scope: dict[str, Any] | None = None,
                   statuses: tuple[str, ...] = findings.CANDIDATE) -> tuple[dict[str, str], dict[str, Any]] | None:
    """The replay slots and the call's `replay_of` for a profile with a finding input; None for every other profile.

    `statuses` are the finding statuses the call may replay (findings.request): a candidate alone, unless the caller
    passes findings.REPLAYED (knight verify --retest, and knight approve --call's dry run). A state-changing replay
    (send, race) replays a candidate alone whatever it is passed, since no retest makes one.

    The request comes from the finding the engagement's audit chain vouches
    for (findings.request), read through `reader`, so its method and path fill
    the slots before the argument hash is taken and the hash binds them. The
    chain is read with `public_key`, the key the call's scope was verified
    with, and `verified_scope`, that scope, so a finding the operator
    rejected is not replayed. The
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
    # replay.active is not request-pinned to the egress proxy and so carries no trust
    # file, so it cannot check an https certificate; the in-image tool would exit before it connected. Knight refuses
    # an https origin for replay.active here, before the container starts, with a fixed reason, and the finding's
    # verdict stays inconclusive. An active-scan finding on https is not replay-verified until replay.active has a
    # trust source (known-gaps.md; option A, a trust anchor in the image, is the owner's).
    if call.get("tool") == "replay" and call.get("profile") == "active" and values.get("scheme") == "https":
        raise findings.FindingError("replay.active has no trust source for an https certificate, so Knight refuses an "
                                    "https origin for it before the call connects; an active-scan finding on https is "
                                    "not replay-verified until replay.active has a trust source")
    state = prof.replay_methods == "state"
    if state and values.get("scheme") == "https":
        raise findings.FindingError(NO_HTTPS_SEND)
    # The finding must be of the call's own lane, so a replay call never builds a request from another lane's finding.
    req = findings.request(call["engagement"], values[names[0]], call["target"], None, values["scheme"], port, reader=reader, lane=call["lane"],
                           public_key=public_key, verified_scope=verified_scope, methods=findings.REPLAY_STATE_METHODS if state else findings.REPLAY_METHODS,
                           statuses=findings.CANDIDATE if state else statuses)
    # Plan decision 4, widened: the send and race profiles resend a finding of the scans that attack, ZAP's
    # active scan and its API scan, and any other is refused before its body is read. ZAP's active scan sends GET alone, so
    # the API scan's findings are what these two profiles have to resend. The staging rule goes with them: the gate holds a
    # destructive API scan to staging (gate.rego api_staging_ok), and a send or a race of what that scan found to the same
    # mark (replay_needs_staging), by the scan's own methods word, which replay_of carries below.
    if state and (req["source"]["tool"], req["source"]["profile"]) not in findings.REPLAY_ACTIVE_SOURCES:
        raise findings.FindingError(f"finding {values[names[0]]} was found by {req['source']['tool']}/{req['source']['profile']}; only a finding from ZAP's active scan or its API scan is resent by this profile")
    # A state-changing replay's body: the pinned member's checked bytes, bound into the request hash and, through the
    # body slot, into the argument hash. Every other replay has none, and its request is the bytes it always was.
    body = send_body(prof, values) if state else b""
    _, sha256 = findings.request_bytes(req["method"], req["path"], req["host_header"], values.get("content_type"), body)
    slots = {"replay.host_header": req["host_header"], "replay.method": req["method"], "replay.path": req["path"]}
    if state:
        slots["replay.body_encoded"] = findings.REPLAY_BODY_PREFIX + base64.b64encode(body).decode("ascii")
    if bursts(prof, values):
        # A race's read of the action's recorded uses: its finding's race row's
        # read, or none, filled here so the argument hash binds both GETs (web.race_uses).
        try:
            slots["replay.uses"] = web.race_uses({"location": {"method": req["method"], "path": req["path"]}})
        except VerifyError as exc:
            raise profile.ProfileError(f"a race call's read of the action's uses comes from {web.TABLE_PATH}, which cannot be read: {exc}") from exc
    replay_of = {"finding": values[names[0]], "tool": req["source"]["tool"], "profile": req["source"]["profile"], "request_sha256": sha256,
                 **({"api_methods": req["source"]["api_methods"]} if "api_methods" in req["source"] else {})}
    # A call sends one control at most, and only ordinal 1 of a request sends it, whatever bound the profile names; the
    # run loop also holds it to a replay of exploit class work once it has read the catalog (control_refusal).
    controls = values.get("controls") or 0
    if controls > parse.REPLAY_CONTROLS:
        raise findings.FindingError(f"a replay call sends one control at most, and this call asks for {controls}")
    if controls and values.get("ordinal") != 1:
        raise findings.FindingError(f"only ordinal 1 of a replayed request sends a control, and this call is ordinal {values.get('ordinal')}")
    # A call that asks for a control send gets the control path the harness built, and its replay_of binds that request.
    if controls:
        if req.get("control_path") is None:
            raise findings.FindingError(f"finding {values[names[0]]} takes no control send: its row reads no body, or its request has no attacked "
                                        "parameter with a value to leave empty")
        slots["replay.control_path"] = req["control_path"]
        replay_of["control_sha256"] = findings.request_bytes(req["method"], req["control_path"], req["host_header"])[1]
    return slots, replay_of


def network_for(target: str | None, box: container.Backend) -> str:
    """Lab names and lab addresses use the internal lab network; everything else the egress bridge. A call on an artifact
    has no target and runs on no network at all.

    A lab address is one inside the lab network's subnets on the call's own backend, the daemon its containers run on.
    The daemons.DaemonError of a daemon that cannot name them is let through, and execute refuses before the claim.
    """
    if target is None:
        return container.NONE
    name = gate_canonical(target)
    if name.endswith(".lab.test"):
        return lab.NETWORK
    if gate.is_ip_literal(name) and any(ipaddress.ip_address(name) in net for net in pinned_lab_subnets(box)):
        return lab.NETWORK
    return guard.EGRESS_NETWORK


def net_lab_pin_path(generation: str) -> Path:
    return paths.home() / NET_STAMPS / f"lab-subnets-{generation}.json"


def pin_net_lab_subnets(box: container.Backend) -> None:
    """Pin the lab subnets knight-net's daemon reports, as `knight lab up --net` leaves them, beside its generation,
    so a call reads the lab as it was made, not as guest root later says it is. Written again
    by each knight lab up --net; nothing on a knight-net with no generation. Raises OSError when it cannot be written."""
    generation = net_generation()
    if generation is None:
        return
    # A generation an off-lab route touched or spent is never pinned,
    # since its guest may have answered a hostile party; a pin made before then still holds.
    path = net_lab_pin_path(generation)
    if not path.exists():
        for mark in (net_generation_touched_path(generation), net_generation_spent_path(generation),
                     _legacy_mark_path(generation, "touched"), _legacy_mark_path(generation, "spent")):
            if _read_mark(mark) is not None:
                raise NetStampError(f"knight-net's generation {generation} was reached off the lab or marked spent ({mark}), so its "
                                    f"lab subnets are not pinned now; {NET_RECREATE}")
    paths.private_dir(path.parent)
    now = sorted(str(net) for net in box.lab_subnets())
    # Written once per generation and never rewritten to follow the guest. The
    # pin is written whole to a file of this call's own and linked into place, which fails when a
    # pin is there, so no partial pin is ever left, and a pin another call made is never removed.
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(8)}")
    try:
        # Inside the try: a write that fails leaves no temp file behind either.
        paths.write_private(tmp, json.dumps(now).encode("utf-8"))
        os.link(tmp, path)
        paths.fsync_dir(path.parent)
        return
    except FileExistsError:
        pass
    finally:
        tmp.unlink(missing_ok=True)
    try:
        with path.open("rb") as fh:
            pinned = json.loads(fh.read(NET_STAMP_MAX))
    except (OSError, ValueError) as exc:
        # A damaged pin is said as a refusal, never a traceback.
        raise NetStampError(f"knight-net's lab subnet pin {path} cannot be read ({exc}); {NET_RECREATE}") from None
    if pinned != now:
        raise NetStampError(f"knight-net's daemon reports the lab subnets {now}, not {pinned} as first pinned for this knight-net; "
                            f"a lab network changed in the guest is never pinned again: {NET_RECREATE}")


def pinned_lab_subnets(box: container.Backend) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """The lab subnets `box` reports, held to the pin `knight lab up --net` wrote when `box` is knight-net's daemon with
    a generation: no pin, or a pin the daemon no longer matches, raises daemons.DaemonError, so
    the call is refused before its claim. Any other daemon's subnets are read as before."""
    found = box.lab_subnets()
    daemon = getattr(box, "daemon", None)
    try:
        generation = net_generation() if daemon is not None and daemon.on_knight_net else None
    except NetStampError as exc:
        raise daemons.DaemonError(str(exc)) from None
    if generation is None:
        return found
    path = net_lab_pin_path(generation)
    try:
        with path.open("rb") as fh:
            pinned = json.loads(fh.read(NET_STAMP_MAX))
    except FileNotFoundError:
        raise daemons.DaemonError("knight-net's lab subnets were never pinned; run knight lab up --net, then the call again") from None
    except (OSError, ValueError) as exc:
        raise daemons.DaemonError(f"knight-net's lab subnet pin {path} cannot be read ({exc}), so no call runs on it") from None
    now = sorted(str(net) for net in found)
    if pinned != now:
        raise daemons.DaemonError(f"knight-net's daemon reports the lab subnets {now}, not {pinned} as knight lab up --net pinned them; "
                                  f"a lab network changed in the guest is not trusted: {NET_RECREATE}")
    return found


def gate_canonical(t: str) -> str:
    return t.lower().rstrip(".")


def call_class(call: dict[str, Any], prof: profile.Profile, catalog_raw: bytes) -> str:
    """The class the gate judges the call by (gate.rego `call_class`): exploit for a replay of exploit class work, which
    the call names in replay_of, read from the catalog's bytes as the gate reads them (`replay_source_class`); the
    profile's own class otherwise. A catalog that cannot be read makes a replay exploit class (fail closed)."""
    if call.get("tool") != "replay":
        return prof.tool_class
    named = call.get("replay_of")
    if not isinstance(named, dict):
        return prof.tool_class
    try:
        profiles = (tools.parse_catalog(catalog_raw).get(named.get("tool")) or {}).get("profiles")
    except Exception:  # noqa: BLE001 - fail closed: a catalog that cannot be read names no class for the replayed work
        return "exploit"
    return "exploit" if isinstance(profiles, dict) and profiles.get(named.get("profile")) == "exploit" else prof.tool_class


# The fixed reason an OAST scan is refused when Knight's callback listener is not up as one well-formed container. No
# silent downgrade to a plain active scan: a blind weakness that cannot be confirmed by a callback is
# not scanned. It names the command, never an address or a path.
OAST_NO_LISTENER = "an OAST scan needs Knight's own callback listener up on the lab, and it is not up as one well-formed listener; bring it up with knight lab up --oast"
# The fixed reason an OAST scan is refused when the listener is up and its interaction log cannot be read whole before
# the call begins. The log's last index at that moment is the lower bound of the call's window: only an interaction above
# it can confirm the call's finding, so a scan whose window cannot be set is never run, for the same reason
# as above: nothing it found could be confirmed or cleared. The advice names the two commands that clear it:
# Docker keeps a container's log for the container's life, across a start in place, so a log that reads wrong
# (an index out of order after a restart, a line on standard error, a log past the size cap) stays wrong until the
# container is removed. `knight lab up --oast` alone starts the same container again and clears nothing.
OAST_NO_SNAPSHOT = ("an OAST scan needs the callback listener's interaction log read before it begins, and the log could not be read whole; the log lasts as "
                    "long as the listener's container, so remove the container with knight lab down, then start a new one with knight lab up --oast")


def is_oast_call(call: dict[str, Any], values: dict[str, Any], catalog_raw: bytes) -> bool:
    """Whether this call is an OAST scan, so the harness reads Knight's callback listener and hands its address to the
    gate and to the tool: the catalog lists the call's profile under its tool's `oast` key and the call's typed `oast`
    input is set.

    Both are required. The catalog check is load-bearing: without it a profile that carried an `oast` input but that the
    catalog does not list under oast would carry the listener, so a mutant dropping it must die. A
    catalog that cannot be read lists no oast profile, so the call is not one (fail closed, no listener).
    """
    try:
        oast_profiles = (tools.parse_catalog(catalog_raw).get(call.get("tool")) or {}).get("oast") or []
    except Exception:  # noqa: BLE001 - fail closed: a catalog that cannot be read lists no oast profile
        return False
    requested = values.get("oast")
    return call.get("profile") in oast_profiles and type(requested) is int and requested > 0


def control_refusal(call: dict[str, Any], prof: profile.Profile, values: dict[str, Any], catalog_raw: bytes) -> str | None:
    """Why the call may not send the control it asks for, or None: a control goes only with a replay of exploit class
    work, by the class the gate judges the call by (`call_class`), read from the catalog bytes the call's hash covers.
    replay_request has already held the count to one and the call to ordinal 1. A catalog that cannot be read never
    gets here: binding.members refuses it first."""
    if not values.get("controls") or call_class(call, prof, catalog_raw) == "exploit":
        return None
    named = call.get("replay_of") or {}
    return f"only a replay of exploit class work sends a control, and {named.get('tool')}/{named.get('profile')} is not exploit class in the catalog"


def rootless_refusal(prof: profile.Profile, ident: dict[str, Any], allow_rootful: bool, basis: str | None = None, cls: str | None = None) -> tuple[str | None, bool]:
    """Why this profile may not run on the daemon `ident` describes, or None, and whether the operator's override let it run.

    Decision 0007: only exploit and capture class work needs a rootless runtime, so recon, scan, analyze and verify
    work runs on a rootful daemon, Docker Desktop's included, and never counts as overridden. `ident` is what
    Backend.identity read from the daemon the call's containers run on, so the answer is never the shell's daemon's.

    `basis` is the call's isolation basis (isolation_basis). confined_vm_runc on knight-net's daemon stands in for a
    rootless runtime (decision 0020, as amended): root in knight-net's VM is root in a VM whose rows passed inside this
    call, so the work runs with no override and none is recorded. A basis on any other daemon, and ci_stand_in
    anywhere, changes nothing.

    `cls` is the call's class as the gate judges it (`call_class`), when it is not the profile's own: a replay of
    exploit class work is exploit class here too, so it needs a rootless runtime or the operator's override.

    The one profile that records traffic is the other way round: it is refused on a rootless daemon, and on one that
    does not say, whatever the override (SENSOR_ROOTLESS), and on a rootful one it needs the override like any other.
    """
    if profile.records_traffic(prof.data) and ident.get("rootless") is not False:
        # No override lifts this one: a rootless daemon's host network is not the host's, so the capture would record
        # nothing and read as a clean segment (decision 0007, the note of 2026-12-22).
        return SENSOR_ROOTLESS.format(name=ident["name"], host=ident["host"]), False
    cls = prof.tool_class if cls is None else cls
    if basis == CONFINED_VM_RUNC and daemons.Daemon(ident["name"], ident["host"]).on_knight_net:
        return None, False
    if cls not in GATED_CLASSES or ident.get("rootless") is True:
        return None, False
    if allow_rootful:
        return None, True
    return f"{cls} class work needs a rootless runtime: the Docker daemon {ident['name']} at {ident['host']} is rootful", False


# What a call on knight-net ran on (its record's and its call entry's isolation_basis), and how a call there is refused.
# confined_vm_runc: on macOS, every knight-net row of confine.net_problems passed inside this call. ci_stand_in: off
# macOS, where there is no knight-net, beside the CI runner's root owned marker alone (ci.marker_path), so CI runs the
# same pipeline on its own daemon and the record says so. On macOS a marker never makes a stand-in.
CONFINED_VM_RUNC = "confined_vm_runc"
CI_STAND_IN = "ci_stand_in"
NET_ROWS_FAILED = "knight-net's confinement rows failed inside this call, so no call runs on it (decision 0020, as amended)"
NET_DESKTOP = "Docker Desktop's daemon never runs knight-net's work (decision 0020, as amended)"
NET_OFF_MACOS = "knight-net runs only on macOS in this version; this host has no knight-net"
# An off-lab call on knight-net goes out through the net relay and the
# turn (daemons.open_route); what still may not is refused for the one call, as policy, and the run goes on.
NET_OFF_LAB_IPV6 = ("an off-lab call on knight-net connects over IPv4 alone, since the turn sends the approved address to Lima's IPv4 "
                    "host alias, so an IPv6 target is refused off the lab")
NET_OFF_LAB_OAST = ("an off-lab call on knight-net has no out-of-band callback (owner decision D5), so an OAST scan is refused off the "
                    "lab; the same scan with its oast input 0 runs, its callback inert")
NET_OFF_LAB_NO_PORT = ("an off-lab call on knight-net reaches its target through the net relay as one address and one port, and this "
                       "profile names no egress_port, so it is refused off the lab")
NET_OFF_LAB_STAND_IN = "the net relay runs only beside knight-net on macOS, so off macOS a call on knight-net is refused off the lab"
# The sign-in walk leaves the lab over https alone. Over http a real sign-in, its code and its tokens would go in clear, which Knight
# refuses for every other sign-in there.
NET_OFF_LAB_WALK = ("oidcflow", "flow")
NET_OFF_LAB_WALK_HTTP = ("oidcflow's sign-in walk goes over http only in the bundled lab: off it the sign-in and the tokens it is handed would go in "
                         "clear, so nothing was sent; ask for the issuer over https")
NET_OFF_LAB_NO_GENERATION = ("knight-net has no generation, so an off-lab call's spend could not be kept where the guest cannot reach it; "
                             "sandbox/vm/knight-net.sh delete, then create, build and start, before any call off the lab")


# Knight's own reasons for keeping a knight-net call in the lab, each a limit of this version, the host or the call as the operator
# wrote it. No target causes one, so no run credential counts a refusal for one (the mark off_lab_refused, failure.MARKS) and
# the run's other calls go on. A generation stamp nobody can read is none of them: somebody may have changed it, so it counts.
NET_OFF_LAB_OWN = frozenset({NET_OFF_LAB_STAND_IN, NET_OFF_LAB_NO_GENERATION, NET_OFF_LAB_IPV6, NET_OFF_LAB_OAST, NET_OFF_LAB_NO_PORT,
                             NET_OFF_LAB_WALK_HTTP})



def net_off_lab_refusal(call: dict[str, Any], values: dict[str, Any], catalog_raw: bytes, family: int, target: str, egress_port: object) -> str | None:
    """Why an off-lab call on knight-net may not go out through the net relay, or None.

    Off macOS there is no relay; an IPv6 call, by its family or its literal, cannot be turned to Lima's IPv4 alias; an
    OAST scan (is_oast_call) would need a callback off the lab, which there is none of; and a profile with no
    `egress_port` is not one address and one port. A sign-in walk (NET_OFF_LAB_WALK) goes
    over https alone; nothing else holds a call the gate allowed, whatever its profile. It is said before the rest, so nobody makes
    knight-net new for a call that would still be refused. Each refuses
    the one call, as policy, and the run goes on (NET_OFF_LAB_OWN); a generation stamp nobody can read refuses it too, and
    counts.
    """
    if not on_macos():
        return NET_OFF_LAB_STAND_IN
    if (call.get("tool"), call.get("profile")) == NET_OFF_LAB_WALK and values.get("scheme") != "https":
        return NET_OFF_LAB_WALK_HTTP
    try:
        if net_generation() is None:
            return NET_OFF_LAB_NO_GENERATION
    except NetStampError as exc:
        return str(exc)
    if family == 6 or (gate.is_ip_literal(target) and ipaddress.ip_address(target).version == 6):
        return NET_OFF_LAB_IPV6
    if is_oast_call(call, values, catalog_raw):
        return NET_OFF_LAB_OAST
    if type(egress_port) is not int:
        return NET_OFF_LAB_NO_PORT
    return None


def marked_off_lab_refusal(extra: dict[str, Any], call: dict[str, Any], values: dict[str, Any], catalog_raw: bytes, family: int, target: str,
                           egress_port: object, own: Callable[[], list[authorize.OwnNetwork]], scope: dict[str, Any]) -> str | None:
    """net_off_lab_refusal's answer, with the mark off_lab_refused put on what the call's record and chain entry will hold when the
    reason is Knight's own (NET_OFF_LAB_OWN), so no run credential counts the refusal (failure.counted). An address Knight would refuse
    off the lab for what it is gets no mark, whatever is said first (target_refused_itself)."""
    reason = net_off_lab_refusal(call, values, catalog_raw, family, target, egress_port)
    if reason in NET_OFF_LAB_OWN and not target_refused_itself(call, target, own, scope):
        extra["off_lab_refused"] = True
    return reason


def target_refused_itself(call: dict[str, Any], target: str, own: Callable[[], list[authorize.OwnNetwork]], scope: dict[str, Any]) -> bool:
    """Whether the target is an address refused off the lab for what it is, such as one of the operator's own machine
    (literal_refusal), or one nobody could ask that of. That refusal is the target's own, so it counts."""
    try:
        return gate.is_ip_literal(target) and literal_refusal(call["target"], target, own, scope) is not None
    except Exception:  # noqa: BLE001 - fail closed: what cannot be asked counts
        return True


def routes_off_lab(ident: dict[str, Any], network: str) -> bool:
    """Whether a call on the daemon `ident` names, on `network`, goes out through the net relay and the turn: an off-lab
    call on knight-net's daemon."""
    return network != lab.NETWORK and daemons.Daemon(ident["name"], ident["host"]).on_knight_net


def through_route(routed: bool, engagement: str, address: str, port: object, extra: dict[str, Any], run_tool: Callable[[], container.Outcome], *,
                  daemon_id: str = "", spend: bool = False, deadline: datetime | None = None,
                  stopped: Callable[[bool], str | None] | None = None, call_id: str = "", keep_output: int = 0,
                  credential: bool = False, filed: Callable[[], bool] | None = None, wait: Callable[[], float] | None = None) -> container.Outcome:
    """box.run for an off-lab call on knight-net, `routed`, inside its route; for any other call, box.run alone.

    After every refusal before it and just before box.run, so before the claim:
    the relay slot is asked of the chain (correction 2; commit.check asks it again under the chain's lock), then the
    relay opens and the turn goes in (daemons.open_route). The relay's pid and start time go in `extra` at once, so the
    call's start names them (commit.entry_data) and a halt can close it (audit.close_relays). Whatever box.run does, the
    relay closes, under the call's hard deadline `deadline`, then the turn goes, before the caller
    records anything; the relay's counts join `extra["net_relay"]`. A
    turn or relay whose end is not confirmed, here or when the route failed to open, marks the call unstopped, which
    spends the daemon through the chain (net_chain_refusal). A route that cannot open raises daemons.RouteError, whose
    class the caller refuses the call with. An exploit class call (`spend`) marks knight-net's daemon `daemon_id` and its
    generation spent before its route opens (decision 0020 point 6's recreate rule); a mark that
    cannot be written opens nothing. A relay that ended before the call did fails the call,
    container.RunError, as Knight's own fault: the tool met a closed port where the target stood, so what it saw is not
    the target's. So does a relay that carried no connection beside a tool that finished as if it had,
    and one whose every dial failed for a cause on this Mac: a turn gone from the guest, another
    call's unturn, or the Mac's network down, never a silent target.

    Before any relay starts: the call's own stop question (`stopped`, box.run's,
    so a halt, a run stop, a lane stop or a hold) is asked, and a stop is the call's outcome with no route opened; the
    stamp and the generation's marks are asked again; an exploit class call waits while any other call of the
    engagement runs on knight-net, and every off-lab route waits while a call carrying a password or a tool key does
    (net_route_blockers); then its spend is marked, naming the call (OWN_MARK), and every off-lab route marks the
    generation touched, which a later call carrying a password or a tool key refuses on; then the blockers are asked
    again under the chain's write lock, so no commit in flight passes between, and a call found then
    refuses with the marks standing, no relay opened. A route that ended early or expired keeps the tool's output as
    sealed evidence, never parsed, up to `keep_output` bytes.
    """
    if not routed:
        return run_tool()
    try:
        held_by = commit.relay_holders(audit.entries(engagement))
    except (audit.AuditError, UnicodeDecodeError) as exc:
        raise daemons.RouteError(f"the audit chain cannot say whether the net relay is free: {exc}", failure.of_error(exc, failure.POLICY)) from None
    if held_by:
        raise daemons.RouteError(commit.relay_busy(held_by), failure.INFRA_TRANSIENT)

    def stop_now() -> str | None:
        # The call's own stop question, not the halt alone; a halt, a run stop, a lane stop
        # or a hold that landed while this call prepared stops it before any relay or turn, asked again once the
        # relay is ready. A question that cannot be answered opens no route.
        if stopped is not None:
            return stopped(False)
        return "engagement halted by kill switch before the tool started" if audit.halted(engagement) else None

    try:
        why = stop_now()
    except Exception as exc:  # noqa: BLE001
        raise daemons.RouteError(f"engagement {engagement}'s stop could not be read ({type(exc).__name__}: {exc}), so no route off the lab opens",
                                 failure.INFRA_TRANSIENT) from None
    if why:
        return container.Outcome(stopped=why)
    # Another call may have spent knight-net since this call's check before its rows.
    # A call that carries a password or a tool key asks the touched mark here too.
    marked = net_stamp_refusal(daemon_id, engagement, credential=credential)
    if marked:
        raise daemons.RouteError(marked, failure.POLICY)
    # A relay that could never start (no profile, no interpreter) is
    # refused before any mark is written, so it spends nothing.
    daemons.route_argv(address, port if type(port) is int else 0, deadline)
    # An exploit class call reaches off the lab only on a knight-net no other
    # call uses, and no off-lab route opens beside a call that carries a password or a tool key.
    route_waits(engagement, spend, locked=False)
    try:
        route, spent, touched = _open_marked(engagement, address, port, extra, stop_now, daemon_id=daemon_id, spend=spend, credential=credential,
                                             call_id=call_id, deadline=deadline, wait=wait)
    except daemons.RouteStopped as exc:
        # A hold, a run stop or a lane stop that landed while the route opened, or while the
        # call waited for the route lock, keeps its own words, and _execute files it as the stop it is: a
        # hold hands the call back unless route_used, a lane stop is the decoy's. A relay it could not see exit is
        # unstopped.
        return container.Outcome(stopped=exc.words, unstopped=exc.left)
    except daemons.RouteError as exc:
        if exc.left:
            extra["unstopped"] = True
        raise
    extra["net_relay"] = {**route.record(), **spent, **touched}
    try:
        if route.timer is None:
            # Armed here too when the route came back unarmed, so no route outlives its deadline.
            route.arm(deadline)
        outcome = run_tool()
    finally:
        route.disarm()
        counts, unconfirmed = _close_locked(route, deadline)
        extra["net_relay"] = {**route.record(), **counts, "closed": not unconfirmed, **({"unconfirmed": unconfirmed} if unconfirmed else {}),
                              **({"ended": route.ended} if route.ended else {}), **({"expired": True} if route.expired else {}), **spent, **touched}
        dropped = [f"{n} {what}" for n, what in ((counts.get("refused", 0), "connections over the relay's cap were refused"),
                                                 (counts.get("failed", 0), f"dial to {address}:{port} failed")) if n]
        if dropped:
            # These reached no target, so the tool's view of them is the relay's doing, not the target's.
            extra["net_relay"]["dropped"] = "; ".join(dropped) + "; the tool saw each as a closed connection"
        if unconfirmed:
            extra["unstopped"] = True
    # A relay a halt signalled fails the call unless the halt is this call's own engagement's,
    # which the run loop's own stop answers. The outcome's unstopped mark is kept, and an
    # outcome that is already a stop stands.
    from knight import netrelay

    if getattr(outcome, "unstopped", False):
        extra["unstopped"] = True
        if getattr(outcome, "cleanup", None):
            extra["cleanup"] = outcome.cleanup  # what may still stand, kept when the route then fails
    excused = filed if filed is not None else (lambda: bool(audit.halted(engagement)))
    if route.ended and not getattr(outcome, "stopped", None) and not (route.ended == netrelay.SIGNALLED and _asked_or_not(excused)):
        keep_unparsed(engagement, outcome, extra, keep_output)
        raise _route_error(f"the net relay ended before the call did ({route.ended}), so the tool met a closed port where the target stood", outcome)
    if route.expired and not getattr(outcome, "stopped", None):
        # The relay ended at the deadline (its timer, or its own wall clock after a sleep of the
        # Mac), so whatever the tool met after it was a closed port, never the target's answer.
        keep_unparsed(engagement, outcome, extra, keep_output)
        late = _route_error("the call's hard deadline passed while it ran, and the net relay ended there, so the tool met a closed port "
                            "where the target stood", outcome)
        # At the window's end this is the window's stop; the run loop reads window_cut only when
        # the hard deadline is the window's end (window_bound).
        late.window_cut = True
        # Here no container was killed at the window's end; the tool had finished.
        late.window_words = ROUTE_EXPIRED_WINDOW  # type: ignore[attr-defined]
        raise late
    _fail_not_carried(engagement, route, counts, outcome, extra, keep_output, address, port)
    return outcome


def mark_guard_left(exc: BaseException, extra: dict[str, Any]) -> str:
    """Mark the call unstopped when its guard failed to start and may still stand (guard.left_of), whatever the exception,
    so a halt or knight reconcile finds it by its labels; there is no start in the chain yet. Returns the refusal's
    failure class, the error's own or infra_transient, so an arm of _execute calls it in its refusal and stays one line;
    the reason's words are guard.words_with_left's."""
    if guard.left_of(exc) is not None:
        extra["unstopped"] = True
    return str(getattr(exc, "failure_class", failure.INFRA_TRANSIENT))


def _lock_until(deadline: datetime | None, wait: Callable[[], float] | None) -> datetime | None:
    """How long a call may wait for knight-net's route lock: until its hard deadline or until what it may still wait
    before its commit (`wait`, the budget's left), whichever is sooner."""
    bounds = [b for b in (deadline, datetime.now(UTC) + timedelta(seconds=max(0.0, wait())) if wait is not None else None) if b is not None]
    return min(bounds) if bounds else None


def _open_marked(engagement: str, address: str, port: object, extra: dict[str, Any], stop_now: Callable[[], str | None], *, daemon_id: str,
                 spend: bool, credential: bool, call_id: str, deadline: datetime | None,
                 wait: Callable[[], float] | None) -> tuple[daemons.NetRoute, dict[str, Any], dict[str, Any]]:
    """Take knight-net's route lock, write the call's marks, ask the waits again under the chain's lock, and open the
    route: the route, holding the lock (close it with _close_locked), and the spend and touched words for the record.

    The lock comes first: its wait asks the call's stop question on every poll
    and once with the lock held, and a wait that runs out refuses before any mark or relay. Anything that fails after
    gives the lock up. A passing refusal once the spend is marked says knight-net is spent now (SPENT_NOW)."""
    lock = daemons.route_lock(_lock_until(deadline, wait), halted=stop_now)
    spent: dict[str, Any] = {}
    try:
        own = f"; {OWN_MARK.format(call_id=call_id)}" if call_id else ""
        # A call that carries a password or a tool key counts its touched mark as used, so a
        # hold refuses and records it with the true reason, never hands back a call whose retry the mark would refuse.
        touched: dict[str, Any] = {"touched": True} if credential else {}
        if spend:
            # Marked before the route opens, so no relay ever stands
            # on an unspent knight-net for an exploit class call; a mark that fails opens nothing.
            unmarked = mark_knight_net_spent(daemon_id, engagement, SPENT_OFF_LAB.format(engagement=engagement) + own)
            spent = {"spent": unmarked is None, **({"unmarked": unmarked} if unmarked else {})}
            # Said in the record even when the route then fails to open: knight-net is spent from here.
            extra["net_relay"] = dict(spent)
            if unmarked:
                raise daemons.RouteError(f"knight-net could not be marked spent before this exploit class call off the lab ({unmarked}), so it does not run",
                                         failure.INFRA_FATAL)
        untouched = mark_generation_touched(TOUCHED_OFF_LAB.format(engagement=engagement) + own)
        if untouched:
            raise daemons.RouteError(untouched, failure.INFRA_FATAL)
        if touched:
            extra["net_relay"] = {**(extra.get("net_relay") or {}), **touched}
        # Asked again now both marks stand, under the chain's write lock. A commit that asked
        # the marks before they were written and wrote its start after is found here; one that has not yet committed
        # meets the marks at its commit. The marks stay: the safe side.
        route_waits(engagement, spend, locked=True)
        # The stamp and the generation's marks are asked again now the lock is held and this call's
        # own marks stand. Another call may have spent or touched knight-net while this one waited for the lock, or
        # after its own lock was gone, or before its relay failed to open and was left; its mark refuses this call here,
        # as policy, before any route opens.
        stamped = net_stamp_refusal(daemon_id, engagement, own=call_id, credential=credential)
        if stamped:
            raise daemons.RouteError(stamped, failure.POLICY)
        why = stop_now()  # asked once more after the lock, the marks and the waits
        if why:
            raise daemons.RouteStopped(why)
        # The route arms the relay's timer at its ready line, with the call's hard deadline.
        route = daemons.open_route(address, port if type(port) is int else 0, halted=stop_now, deadline=deadline)
    except daemons.RouteError as exc:
        daemons.release_route_lock(lock)
        if spent.get("spent") and exc.failure_class == failure.INFRA_TRANSIENT and not isinstance(exc, daemons.RouteStopped):
            raise daemons.RouteError(Refusal(f"{exc}; {SPENT_NOW}", **exc.sealed), exc.failure_class, left=exc.left) from None
        raise
    except BaseException:
        daemons.release_route_lock(lock)
        raise
    route.lock = lock
    return route, spent, touched


def _close_locked(route: daemons.NetRoute, deadline: datetime | None) -> tuple[dict[str, int], list[str]]:
    """Close the route (daemons.close_route), then give up the route lock _open_marked took, whatever the close did."""
    try:
        return daemons.close_route(route, deadline=deadline)
    finally:
        daemons.release_route_lock(route.lock)
        route.lock = None


# What a finished call's relay counts say when no connection of the call reached the target, said as known and no
# more. Each fails the call as Knight's own.
ROUTE_CARRIED_NOTHING = "no connection of this call reached its relay"
ROUTE_ALL_REFUSED = "every connection of this call that reached its relay was refused at the relay's cap"
ROUTE_COUNTS_UNREAD = "its relay's counts were never read, so whether any connection of this call reached it is not known"
ROUTE_DIALS_LOCAL = "every dial this call's relay made to {address}:{port} failed on this Mac ({local}: no route, no network or no source address)"


def _fail_not_carried(engagement: str, route: daemons.NetRoute, counts: dict[str, int], outcome: Any, extra: dict[str, Any], keep_output: int,
                      address: str, port: object) -> None:
    """Raise container.RunError when the relay's counts say no connection of the call reached the target
    (_route_not_carried), the tool's output kept unparsed as an early end's is (keep_unparsed). A tool that itself
    exited with a failure keeps its own reason, the counts' words beside it in the record's `net_relay` (`uncarried`);
    a call whose every dial failed on the Mac fails whatever its exit. A stop, and a relay that ended or expired, which
    the run loop has already judged, are left as they are."""
    if getattr(outcome, "stopped", None) or route.ended or route.expired:
        return
    why = _route_not_carried(counts, address, port)
    if why is None:
        return
    code = getattr(getattr(outcome, "proc", None), "returncode", 0)
    if code and not why.startswith("every dial"):
        extra.setdefault("net_relay", {})["uncarried"] = why
        return
    keep_unparsed(engagement, outcome, extra, keep_output)
    raise _route_error(why, outcome)


def _route_error(words: str, outcome: Any) -> container.RunError:
    """The RunError a route that failed its call raises after the tool returned, carrying the outcome's egress proxy
    report, the recorder's report (`relay`) and its guard's counts (`relay_guard`) as container.Docker._run's own raise
    does, so the call's proxy log and facts and the recorder's log are sealed all the same;
    and a plain browse's guard count (`browse_guard`), so an off-lab browse whose
    route failed keeps it."""
    error = container.RunError(words)
    error.egress = getattr(outcome, "egress", None)
    error.relay = getattr(outcome, "relay", None)
    error.relay_guard = getattr(outcome, "relay_guard", None)
    error.browse_guard = getattr(outcome, "browse_guard", None)
    return error


def _route_not_carried(counts: dict[str, int], address: str, port: object) -> str | None:
    """Why the relay's counts say no connection of the call reached the target, or None:
    counts never read; nothing reached the relay at all; every connection that reached it refused at its
    cap; or every dial failed for a cause on this Mac (the relay's `local` count). A target that refused or was silent
    is its own answer."""
    if type(counts.get("connections")) is not int:
        return ROUTE_COUNTS_UNREAD
    carried, refused, failed, local = counts["connections"], counts.get("refused", 0), counts.get("failed", 0), counts.get("local", 0)
    if carried or (failed and failed != local):
        return None
    if failed:
        return ROUTE_DIALS_LOCAL.format(address=address, port=port, local=local)
    return ROUTE_ALL_REFUSED if refused else ROUTE_CARRIED_NOTHING


def unparsed_cap(output_cap: int, *, token: object, password: object, piped: bool, framed: bool) -> int:
    """How much of a finished tool's stdout keep_unparsed may store: nothing for a call that carried
    a tool key or a password, whose output may hold it, nothing for a model pipe's stream or a framed call's members,
    which are trusted only once every frame verifies; else the output cap, as halt() keeps a stopped tool's output."""
    return 0 if token is not None or password is not None or piped or framed else output_cap


def keep_unparsed(engagement: str, outcome: Any, extra: dict[str, Any], cap: int) -> None:
    """Keep a finished tool's stdout, at most `cap` bytes, as sealed evidence never parsed, when its route ended early
    or expired: for an exploit class call it is the record of what was done to the target. A
    `cap` of 0 keeps nothing (unparsed_cap: a token or password call's, a model pipe's, a framed call's)."""
    proc = getattr(outcome, "proc", None)
    stdout = getattr(proc, "stdout", None)
    if cap > 0 and isinstance(stdout, bytes) and stdout:
        try:
            sha = store_evidence(engagement, stdout[:cap])
        except Exception as exc:  # noqa: BLE001 - said, and the route's own error raised
            extra.setdefault("net_relay", {})["evidence_unkept"] = f"the tool's output could not be stored ({type(exc).__name__}: {exc})"
            return
        extra["output"] = "unparsed"
        extra.setdefault("net_relay", {})["evidence_sha256"] = sha


WINDOW_KILLED = "this call's container was killed"
ROUTE_EXPIRED_WINDOW = "the net relay ended there, so what the tool met after it was a closed port; the tool had finished by then"
NET_EXPLOIT_WAITS = ("an exploit class call off the lab waits while another call of this engagement runs on knight-net (audit chain "
                     "entries {starts}): what a hostile target answers must reach no call already running there")
NET_CREDENTIAL_WAITS = ("an off-lab call waits while a call of this engagement that carries a password or a tool key runs on knight-net "
                        "(audit chain entries {starts}): a hostile target must never answer inside the machine that holds it")
# The (lane, tool) pairs that can carry a password or a tool key: a start of one that does not say whether it did, one
# written before the start said so, counts as carrying one.
CREDENTIAL_TOOLS = frozenset((r.lane, r.tool) for r in (*accounts.PROFILES, *toolkey.PROFILES, toolkey.CONFIRM))


def start_credential(call: dict[str, Any], carried: bool) -> bool | None:
    """What a call's start says of a password or a tool key: true when it carried one, false
    for a tool that can carry one and did not, and nothing for any other tool, so its start keeps its bytes."""
    if carried:
        return True
    return False if (call.get("lane"), call.get("tool")) in CREDENTIAL_TOOLS else None


def start_carries_credential(data: dict[str, Any]) -> bool:
    """Whether a start on knight-net carried a password or a tool key: its `credential` mark, or, when it has none, a
    tool that can carry one (CREDENTIAL_TOOLS)."""
    if "credential" in data:
        return data["credential"] is not False
    return (data.get("lane"), data.get("tool")) in CREDENTIAL_TOOLS


def net_route_blockers(entries: list[dict[str, Any]], spend: bool, generation: str | None = None) -> tuple[list[int], list[int]]:
    """The open starts of a chain that ran on knight-net: every one for an exploit class call (`spend`,
    b), and the ones that carried a password or a tool key for any off-lab route.

    A start no outcome answers blocks too, but only on the knight-net it ran on:
    a start that names another generation ran on a knight-net since deleted, and blocks
    nothing; one that names this `generation`, or names no generation at all (written before starts named it), blocks;
    a start that says its knight-net had no generation file (NO_GENERATION_WORD) names that word, and blocks nothing,
    since no off-lab route opens on a knight-net with none. The daemon id alone never decides it, since the guest reports it. Only this
    engagement's committed starts are read (`entries`): a row of docs/engineering/known-gaps.md."""
    running = {e["seq"]: e["data"] for e in audit.open_starts(entries) if isinstance(e.get("data"), dict) and _ran_on_knight_net(e["data"].get("daemon"))}
    running |= _unanswered_net_starts(entries)
    running = {seq: data for seq, data in running.items() if "generation" not in data or data["generation"] == generation}
    seqs = sorted(running)
    return (seqs if spend else [], [s for s in seqs if start_carries_credential(running[s])])


def net_start_generation(on_net: bool) -> str | None:
    """The generation a knight-net start names: this knight-net's; NO_GENERATION_WORD on a
    knight-net whose generation file is simply not there, so such a start, which no off-lab
    call can run beside, never blocks a recreated knight-net for good; and None off knight-net, off macOS, or when the
    file is there and cannot be read, so the start names none and blocks as an older one does."""
    if not on_net:
        return None
    try:
        generation = net_generation()
    except NetStampError:
        return None
    if generation is None:
        return NO_GENERATION_WORD if on_macos() else None
    return generation


# What a knight-net start names when its knight-net has no generation file at all.
NO_GENERATION_WORD = "none"


def route_waits(engagement: str, spend: bool, *, locked: bool) -> None:
    """Raise daemons.RouteError, infra_transient, when net_route_blockers names a start, read plain or, `locked`,
    under the chain's write lock (audit.ask_locked); a chain that cannot be read raises too, so no route opens on its word."""
    try:
        generation = net_generation()
        entries_of = audit.ask_locked if locked else (lambda engagement, ask: ask(audit.entries(engagement)))
        others, carrying = entries_of(engagement, lambda entries: net_route_blockers(entries, spend, generation))
    except NetStampError as exc:
        raise daemons.RouteError(str(exc), failure.POLICY) from None
    except (audit.AuditError, UnicodeDecodeError, OSError) as exc:
        raise daemons.RouteError(f"the audit chain cannot say whether another call runs on knight-net: {exc}", failure.of_error(exc, failure.POLICY)) from None
    if generation is None and on_macos():
        # With no generation to compare, every start that names one would be skipped, and the
        # touched mark would say nothing to mark. No off-lab route opens on a knight-net with no generation.
        raise daemons.RouteError(NET_OFF_LAB_NO_GENERATION, failure.POLICY)
    if carrying:
        raise daemons.RouteError(NET_CREDENTIAL_WAITS.format(starts=", ".join(str(s) for s in carrying)), failure.INFRA_TRANSIENT)
    if others:
        raise daemons.RouteError(NET_EXPLOIT_WAITS.format(starts=", ".join(str(s) for s in others)), failure.INFRA_TRANSIENT)


TOUCHED_OFF_LAB = "an off-lab route was about to open through the net relay for a call of engagement {engagement}"


def route_used(extra: dict[str, Any]) -> bool:
    """Whether a call's route did anything a hand-back would lose: a spend written, or any
    connection the relay counted. Such a call is refused and recorded, never handed back."""
    relay = extra.get("net_relay")
    if not isinstance(relay, dict):
        return False
    if relay.get("spent") or relay.get("touched"):
        return True
    if "pid" in relay and (relay.get("ended") or relay.get("expired") or type(relay.get("connections")) is not int):
        # A relay that opened and whose counts are not known whole (it ended early,
        # expired, or gave no closed line) counts as used, never as a route that carried nothing.
        return True
    return any(type(relay.get(k)) is int and relay[k] > 0 for k in ("connections", "refused", "failed", "local", "to_target", "from_target"))


def _asked_or_not(filed: Callable[[], object]) -> bool:
    """Whether a stop _execute will file ended a signalled relay: the halt, this lane's stop, or the run's kill,
    never a revoked proof that killed nothing nor a hold. False when it cannot be answered: the call
    then fails, which is the safe side here."""
    try:
        return bool(filed())
    except Exception:  # noqa: BLE001
        return False


def mark_knight_net_spent(daemon_id: str, engagement: str, why: str) -> str | None:
    """Mark knight-net spent for `why`, its daemon's stamp and its Mac-side generation both, so the mark holds
    whatever id the guest's daemon later reports: every knight-net spend
    goes through here. None, or why either mark could not be written."""
    unmarked = [mark_net_spent(daemon_id, engagement, why)]
    try:
        generation = net_generation()
    except NetStampError as exc:
        unmarked.append(str(exc))
    else:
        # None off macOS, or on a knight-net older than its generation, where no off-lab call runs
        # (NET_OFF_LAB_NO_GENERATION): the stamp alone, as before.
        if generation is not None:
            unmarked.append(mark_generation_spent(generation, why))
    return "; ".join(u for u in unmarked if u) or None


def on_macos() -> bool:
    """Whether this host is macOS, the one platform knight-net runs on in this version."""
    return sys.platform == "darwin"


def isolation_basis() -> tuple[str | None, str | None]:
    """The isolation basis of a call on knight-net's daemon, asked inside the call, and None; or None and why it is refused.

    On macOS, confined_vm_runc when confine.net_problems names no problem, the net relay's port among its rows, and a refusal naming each one otherwise; a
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
    return (CI_STAND_IN, None) if beside_ci_marker() else (None, NET_OFF_MACOS)


def beside_ci_marker() -> bool:
    """Whether this host is a CI runner that stands in for a daemon Knight does not have there: the root-owned marker
    is in place (ci.marker_path, anchor.root_owned_problem). A marker that cannot be read is none."""
    # Imported here: ci imports this module (as supply.py does).
    from knight import ci

    try:
        return anchor.root_owned_problem(ci.marker_path()) is None
    except OSError:
        return False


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
NET_RECREATE = "recreate it with sandbox/vm/knight-net.sh delete, create, build and start"
# A refusal never names another engagement: its id may be a client's name, and the report prints a refusal's words in
# both tiers. The id is kept in the call's sealed record alone (Refusal.sealed).
ANOTHER_ENGAGEMENT = "another engagement"


# "engagement <id>" in a mark's or a refusal's words, the id in paths.SAFE_ID's characters.
ENGAGEMENT_NAMED = re.compile(r"\bengagement ([A-Za-z0-9_.-]{1,128})")


def unsaid(words: str, engagement: str | None) -> str:
    """`words` with every "engagement <id>" that is not `engagement`'s own said as ANOTHER_ENGAGEMENT, and the ids cut
    kept in Refusal.sealed (`other_engagements`) for the sealed record alone. Read-time, so a mark
    an older Knight wrote with another engagement's id is cut the same way. With no `engagement`, every id is cut.
    `words` back unchanged, as a plain string, when it names no other engagement."""
    others: list[str] = []

    def cut(found: re.Match[str]) -> str:
        # The id as found: an id may end in a full stop, and no mark puts one after it.
        named = found.group(1)
        if named == engagement:
            return found.group(0)
        others.append(named)
        return ANOTHER_ENGAGEMENT

    said = ENGAGEMENT_NAMED.sub(cut, words)
    if not others:
        return words
    sealed = dict(getattr(words, "sealed", None) or {})
    sealed["other_engagements"] = sorted({*sealed.get("other_engagements", []), *others})
    return Refusal(said, **sealed)


def refusal_of(error: BaseException) -> str:
    """An error's words as a refusal's reason, carrying on its `sealed` (daemons.RouteError's, or the Refusal it was
    raised with, as audit.append raises a commit check's), so a refusal that passed through a raise keeps what goes to
    the sealed record alone. A guard the error left standing is named after its words
    (guard.words_with_left)."""
    sealed = getattr(error, "sealed", None) or getattr(error.args[0] if error.args else None, "sealed", None)
    said = guard.words_with_left(error)
    return Refusal(said, **sealed) if sealed else said


class Refusal(str):
    """A refusal's words, as every reader shows them, with what they may not say kept apart (`sealed`) for the call's
    sealed run record alone (write_record)."""

    sealed: dict[str, Any]

    def __new__(cls, words: str, **sealed: Any) -> Refusal:
        made = super().__new__(cls, words)
        made.sealed = sealed
        return made
SPENT_UNSTOPPED = "a call of engagement {engagement} may still run on it"
SPENT_ROWS = "its confinement rows failed inside a call of engagement {engagement}"
SPENT_OFF_LAB = "an off-lab route was about to open through the net relay for an exploit class call of engagement {engagement}"
# Said after a passing refusal of an exploit class call's route, whose spend already stands: a call that would wait and
# try again meets its spend first.
SPENT_NOW = ("knight-net is spent now all the same, since this exploit class call marked it before its route opened: "
             "recreate it with sandbox/vm/knight-net.sh delete, create, build and start before its next call")
GENERATION = re.compile(r"[0-9a-f]{32}")


def net_generation_path() -> Path:
    """Where sandbox/vm/knight-net.sh create writes knight-net's generation: under the operator's home,
    beside the wrapper's run stamp, keyed on the resolved instance path as the stamp is. The guest cannot reach it."""
    lima = os.path.realpath(str(confine.lima_home()))
    key = hashlib.sha256(f"{lima}/{confine.NET}".encode()).hexdigest()[:16]
    return paths.net_shared_dir() / f"generation.{key}"


def net_generation() -> str | None:
    """knight-net's generation as create wrote it, 32 lowercase hexadecimal digits, or None when it is not there or not
    that: a knight-net created by an older wrapper has none, and no off-lab call runs on it (NET_OFF_LAB_NO_GENERATION).
    None off macOS, where the wrapper never runs and knight-net is a stand-in."""
    if not on_macos():
        return None
    path = net_generation_path()
    try:
        text = path.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError) as exc:
        # Only a missing file is none; one there that cannot be read refuses.
        raise NetStampError(f"knight-net's generation {path} cannot be read ({exc}), so no call runs on it") from None
    if not GENERATION.fullmatch(text):
        raise NetStampError(f"knight-net's generation {path} is not 32 lowercase hexadecimal digits, so no call runs on it; {NET_RECREATE}")
    return text


def net_generation_spent_path(generation: str) -> Path:
    """Beside the generation, in the folder every Knight home reads."""
    return paths.net_shared_dir() / f"generation-{generation}.spent"


def net_generation_engagement_path(generation: str) -> Path:
    """The engagement the generation first served, beside it."""
    return paths.net_shared_dir() / f"generation-{generation}.engagement"


def _legacy_mark_path(generation: str, kind: str) -> Path:
    """Where an older Knight wrote a generation's mark, in one Knight home: still read, so a mark it
    left still refuses there."""
    return paths.home() / NET_STAMPS / f"generation-{generation}.{kind}"


def mark_generation_spent(generation: str, why: str) -> str | None:
    """Mark knight-net's generation spent for `why`, so every later call on this knight-net is refused until it is
    recreated, whatever id its daemon reports; None, or why the mark could not be written."""
    try:
        path = net_generation_spent_path(generation)
        daemons.net_shared_private()
        paths.write_private(path, why.encode("utf-8"))
    except FileExistsError:
        return None
    except OSError as exc:
        return f"knight-net's generation {generation} could not be marked spent ({exc.strerror or exc}); {NET_RECREATE} before its next call"
    return None


def net_generation_refusal(*, own: str = "", credential: bool = False, engagement: str | None = None) -> str | None:
    """Why no call may run on this knight-net by its generation's spent mark, or None; for a
    `credential` call, by its touched mark too. A mark naming `own` (OWN_MARK) is the call's own.

    The marks are read beside the generation, where every Knight home finds them, and in this
    home, where a Knight before 2045 wrote them, so a mark it left still refuses here. Given an `engagement`, a
    generation bound to another engagement (net_generation_engagement_path) refuses it too, whatever id the guest's
    daemon reports."""
    try:
        generation = net_generation()
    except NetStampError as exc:
        return str(exc)
    if generation is None:
        return None
    if engagement is not None:
        bound = _read_mark(net_generation_engagement_path(generation))
        if bound is not None and bound != engagement:
            if isinstance(bound, MarkUnread):
                return bound
            return Refusal(f"knight-net's generation {generation} served {ANOTHER_ENGAGEMENT}; {NET_RECREATE} before engagement {engagement}",
                           served_engagement=bound)
    marks = [(net_generation_spent_path(generation), "is marked for recreate"),
             (_legacy_mark_path(generation, "spent"), "is marked for recreate")]
    if credential:
        marks += [(net_generation_touched_path(generation), TOUCHED_REFUSAL), (_legacy_mark_path(generation, "touched"), TOUCHED_REFUSAL)]
    for path, said in marks:
        why = _read_mark(path)
        if why is None or _own_mark(why, own, every_line=path.name.endswith(".touched")):
            continue
        if isinstance(why, MarkUnread):
            return why
        # A mark's own words name the engagement that wrote it; another one's id is never said.
        return unsaid(f"knight-net's generation {generation} {said}: {why}; {NET_RECREATE} before its next call", engagement)
    return None


# Where a mark names the call that wrote it, so that call's own later checks pass it.
OWN_MARK = "call {call_id}"
MARK_UNREAD = "cannot read knight-net's generation mark"


class MarkUnread(str):
    """Knight's own words for a mark that is there and cannot be read (_read_mark), told apart by their type, never by
    how a mark's text begins, so a mark file whose text begins with MARK_UNREAD is still a mark."""
TOUCHED_REFUSAL = ("was reached off the lab by an earlier call, so a hostile party may have answered inside it, and no call that carries a "
                   "password or a tool key runs on it")


def _own_mark(why: str, own: str, *, every_line: bool) -> bool:
    """Whether a mark is the asking call's own: it names `own` (OWN_MARK). A touched mark holds one line per route
    (mark_generation_touched), so it is the call's own only when every line is, and a mark too long to read whole is
    never one's own."""
    if not own:
        return False
    named = OWN_MARK.format(call_id=own)
    if not every_line:
        return named in why
    lines = [line for line in why.splitlines() if line.strip()]
    return len(why.encode("utf-8")) < NET_STAMP_MAX and bool(lines) and all(named in line for line in lines)


def _read_mark(path: Path) -> str | None:
    """A generation mark's reason, None when there is none: only a missing file is none (os.lstat);
    anything else there that cannot be read is said as MARK_UNREAD, which refuses."""
    try:
        os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return MarkUnread(f"{MARK_UNREAD} {path} ({exc.strerror or exc}), so no call runs on it")
    try:
        # Something is there: from here even a missing target (a link to nowhere) refuses. Opened as a stamp is
        # (NET_STAMP_OPEN: no link followed, no blocking on a named pipe).
        fd = os.open(path, NET_STAMP_OPEN)
        try:
            return os.read(fd, NET_STAMP_MAX).decode("utf-8", errors="replace").strip()
        finally:
            os.close(fd)
    except OSError as exc:
        return MarkUnread(f"{MARK_UNREAD} {path} ({exc.strerror or exc}), so no call runs on it")


def net_generation_touched_path(generation: str) -> Path:
    """Beside the generation, in the folder every Knight home reads."""
    return paths.net_shared_dir() / f"generation-{generation}.touched"


def mark_generation_touched(why: str) -> str | None:
    """Mark knight-net's generation touched: an off-lab route of any class opens on it. None,
    or why it could not be written; there is none to mark off macOS or on a knight-net with no generation."""
    try:
        generation = net_generation()
    except NetStampError as exc:
        return str(exc)
    if generation is None:
        return None
    try:
        path = net_generation_touched_path(generation)
        daemons.net_shared_private()
        # One line per route, appended, so a call's own line never hides another route's.
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            # Whole or raised (paths._write_all loops), and begun with a newline, so a line an earlier write cut short
            # stands alone and is never read as this call's.
            paths._write_all(fd, ("\n" + why.replace("\n", " ") + "\n").encode("utf-8"))
            paths.flush(fd)
        finally:
            os.close(fd)
        paths.fsync_dir(path.parent)
    except OSError as exc:
        return f"knight-net's generation {generation} could not be marked touched ({exc.strerror or exc}), so no route off the lab opens"
    return None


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


def net_stamp_refusal(daemon_id: str, engagement: str, *, own: str = "", credential: bool = False) -> str | None:
    """Why a call of `engagement` may not run on knight-net's daemon `daemon_id`, by its stamp, or None.

    A spent daemon refuses every call; a daemon that served another engagement refuses this one; a stamp that cannot
    be read refuses (read_net_stamp). A daemon with no stamp, or one that serves this engagement, refuses nothing.
    First, a knight-net whose Mac-side generation is marked spent refuses every call, whatever id its daemon now reports
    (net_generation_refusal). A mark that names `own`, the asking call's own id (OWN_MARK), never refuses it: an exploit
    class call marks before its route opens and is asked again at its commit. A `credential`
    call, one that carries a password or a tool key, also refuses on a generation any off-lab route touched.
    """
    spent = net_generation_refusal(own=own, credential=credential, engagement=engagement)
    if spent:
        return spent
    try:
        found = read_net_stamp(daemon_id)
    except NetStampError as exc:
        return str(exc)
    if found is None:
        return None
    if found["spent"] and not (own and OWN_MARK.format(call_id=own) in found["spent"]):
        return unsaid(f"knight-net's daemon {daemon_id} is marked for recreate: {found['spent']}; {NET_RECREATE} before its next call", engagement)
    if found["engagement"] != engagement:
        return Refusal(f"knight-net's daemon {daemon_id} served {ANOTHER_ENGAGEMENT}; {NET_RECREATE} before engagement {engagement}",
                       served_engagement=found["engagement"])
    return None


def _net_stamp_bytes(daemon_id: str, engagement: str, spent: str | None) -> bytes:
    return json.dumps({"daemon_id": daemon_id, "engagement": engagement, "spent": spent}, sort_keys=True).encode("utf-8")


def bind_net_stamp(daemon_id: str, engagement: str) -> tuple[str, str] | None:
    """Bind knight-net's daemon `daemon_id` to `engagement` when its stamp names none yet, and give None, or why the
    call is refused with its class.

    The stamp is created new and never overwritten (paths.write_private), so of two engagements racing to a fresh
    daemon one binds it and the other is refused, policy, by the stamp it then reads. A stamp that cannot be written
    refuses as Knight's own state, infra_fatal.

    First the generation is bound to `engagement` the same way, beside it (bind_net_generation),
    so another engagement is refused on it whatever id the guest's daemon then reports.
    """
    generation_bound = bind_net_generation(engagement)
    if generation_bound:
        return generation_bound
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


# A link refused because the filesystem makes none: a recreate would
# not help, so the advice is the folder's.
NO_HARD_LINKS = frozenset({errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EXDEV})
NET_NO_HARD_LINKS = ("knight-net's shared folder {folder} is on a filesystem that cannot make hard links ({exc}), which knight-net's marks "
                     "need: put that folder on one that can (the Mac's own disk), then run the call again")


def bind_net_generation(engagement: str) -> tuple[str, str] | None:
    """Bind knight-net's generation to `engagement` when it names none yet, in a file beside it that is never
    overwritten; None, or why the call is refused with its class. Nothing to bind off macOS or on
    a knight-net with no generation.

    Written whole to a file of this call's own and linked into place, as the lab pin is:
    no reader ever meets it empty, and a crash leaves no empty mark behind."""
    try:
        generation = net_generation()
    except NetStampError as exc:
        return str(exc), failure.INFRA_FATAL
    if generation is None:
        return None
    path = net_generation_engagement_path(generation)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(8)}")
    try:
        daemons.net_shared_private()
        paths.write_private(tmp, engagement.encode("utf-8"))
        os.link(tmp, path)
        paths.fsync_dir(path.parent)
    except FileExistsError:
        refused = net_generation_refusal(engagement=engagement)
        return (refused, failure.INFRA_FATAL if isinstance(refused, MarkUnread) else failure.POLICY) if refused else None
    except (OSError, anchor.AnchorError) as exc:
        if getattr(exc, "errno", None) in NO_HARD_LINKS:
            return NET_NO_HARD_LINKS.format(folder=path.parent, exc=exc), failure.INFRA_FATAL
        return (f"knight-net's generation {generation} cannot be bound to engagement {engagement} ({exc}); {NET_RECREATE}",
                failure.INFRA_FATAL)
    finally:
        tmp.unlink(missing_ok=True)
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


def net_missing_chain_refusal(daemon_id: str, engagement: str) -> tuple[str, str] | None:
    """Why a knight-net call of `engagement` may not run because its audit chain holds no entries while sealed state is
    on disk (keystore.missing_chain_refusal), with the refusal's class; or None. Its caller returns it non-recorded:
    recording it would append a `call` entry and so create the very chain it reports missing, clearing the refusal for
    the next call and making its message false. An unreadable chain is net_chain_refusal's own
    recorded branch, read and classed there, not here. It writes nothing of its own."""
    try:
        chain = audit.entries(engagement)
    except (audit.AuditError, UnicodeDecodeError):
        return None  # unreadable: the chain exists; net_chain_refusal reads it, records and classes that refusal
    try:
        missing = keystore.missing_chain_refusal(engagement, chain)
    except keystore.KeystoreError as exc:
        return (f"the store of engagement {engagement} cannot be read, so whether a call may still run on knight-net's "
                f"daemon {daemon_id} cannot be checked, and no call runs on it: {exc}"), failure.of_error(exc, failure.POLICY)
    return (missing, failure.POLICY) if missing is not None else None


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


def net_commit_refusal(chain: list[dict[str, Any]], daemon_id: str, engagement: str, *, own: str = "", credential: bool = False) -> tuple[str, str] | None:
    """net_chain_refusal's check once more, on the chain a call's commit verified under the chain's write lock
    (commit_call), with the refusal's class; or None. It writes nothing, so the call refused here leaves the spent
    mark to the next call's check.

    While knight reconcile settles an open start it holds that start's lease, so the check before the claim reads the
    start as a live call's and lets the call through; reconcile then abandons it. Here the `call` entries refuse as
    there, and so does a start on knight-net's daemon that an abandoned `call` entry names and no other outcome does:
    its process is gone, so no lease is asked. A start that no outcome names at all is left to the check before the
    claim, since only the lease probe tells it from a call still running. The stamp and the generation's marks are
    asked again first: another call may have spent knight-net since this call's own check,
    and a mark naming `own`, this call's id, never refuses it."""
    stamped = net_stamp_refusal(daemon_id, engagement, own=own, credential=credential)
    if stamped:
        return stamped, failure.POLICY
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


def lookup_refusal(target: str | None, network: str, ident: dict[str, Any]) -> str | None:
    """Why this call's lab name will not be looked up on the daemon `ident` describes, or None, decided before any claim.

    A lab name is looked up behind a guard open only to Docker's resolver, which holds only on a Docker Engine whose
    internal networks forward nothing from the host's own resolvers (26 or later, the CVE-2024-29018 fix; doctor holds
    the lanes daemon to the same floor). Another engine, such as Podman, runs no resolver at 127.0.0.11, so no upgrade
    of it helps and it is refused in those words. An address needs no lookup, and a name off the lab is looked up by
    the harness over DNS over HTTPS, on no daemon at all.
    """
    if target is None or gate.is_ip_literal(target) or network != lab.NETWORK:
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
    be the number 4 or 6, a bool not counting as one, and an address target must be of it. A call on an artifact
    connects over none: it reads as 4, whose command line carries no family's arguments.
    """
    if "target" not in call:
        return 4, None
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
            if not any(n.version == 6 for n in pinned_lab_subnets(box)):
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
    unserved = unserved_family(call, prof, 6)
    return ipv6_path_refusal(network, ident, box) if unserved is None else f"{unserved}, so a family 6 call to it is recorded untested"


def unserved_family(call: dict[str, Any], prof: profile.Profile, family: int) -> str | None:
    """Why a call of `family` never runs its profile, whatever its network, or None when the profile serves it."""
    if prof.serves(family):
        return None
    named = "/".join(p for p in (call["lane"], call["tool"], call.get("profile")) if p)
    return f"the {named} profile names no family {family} arguments (family_args)"


def dry_result(call: dict[str, Any], prof: profile.Profile, family: int, template: list[str]) -> Result:
    """What a dry run returns once the call is built. It refuses a call its profile's families leave out, which a run
    refuses only after the gate allows it, so knight approve --call and a plan batch never sign for a call no machine
    runs. Whether this machine has an IPv6 path is not asked: another machine may run the call."""
    unserved = unserved_family(call, prof, family)
    if unserved is not None:
        return Result("refused", call, reasons=[f"{unserved}, so knight run never makes a family {family} call to it"], argv=template, failure_class=failure.POLICY)
    return Result("dry_run", call, argv=template)


def literal_refusal(call_target: str, target: str, own: Callable[[], list[authorize.OwnNetwork]] | None = None, scope: dict[str, Any] | None = None) -> str | None:
    """Why an address given as a target off the lab is refused before the claim, or None.

    `target` is the address in its one spelling and `call_target` as the call gave it. Off the lab the tool joins its
    guard's network namespace, so a loopback address there is the guard's own empty loopback. An IPv4 address on the
    never-connect list (a cloud metadata address, link-local, Docker Desktop's host network and the rest of
    addresses.NEVER_V4, with mac_ranges.MAC_NEVER_V4 on macOS) is refused here in every mode, before any claim, and the
    gate refuses it too (decision 0030). In both families, an address inside Knight's own networks for the call's
    daemon, as `own` reads them (authorize.own_networks: knight-egress and the lab network's subnets, this machine's
    addresses, and the prefixes it is on unless a target of `scope` lies inside one), is refused as the screen refuses
    such an answer. `own` may raise, and the caller refuses the call on it.
    """
    ip = ipaddress.ip_address(target)
    if ip.is_loopback:
        return f"{call_target!r} names this machine; off the lab the tool's loopback is the guard's own empty namespace, so there is nothing to test"
    kind = mac_ranges.never_kind(ip) if ip.version == 4 else None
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


def client_on_lab_refusal(call_target: str, target: str, network: str, scope: dict[str, Any], box: container.Backend) -> str | None:
    """Why an address given as a target runs nowhere while the lab holds its range, or None.

    Docker gives the lab network a range out of the private ones, which a client's network uses too, and network_for
    sends every address in that range to the lab. The call would then test a practice service with planted holes, and
    its findings would bear the client's address. Only a self_owned scope, whose owner lists the lab's addresses as
    their own, names the lab by address; a letter and an internal scope name it as *.lab.test alone.

    The words send the operator to take the lab down. Docker gives a new network the first range that is free, so
    knight-egress is made to exist first, while the lab still holds its own: made after, it could take the very range
    the lab gave back, and the client's address would then be refused as Knight's own. Raises daemons.DaemonError when
    the daemon does not answer.
    """
    if network != lab.NETWORK or not gate.is_ip_literal(target):
        return None
    authorization = scope.get("authorization")
    if isinstance(authorization, dict) and authorization.get("mode") == "self_owned":
        return None
    said = (f"{call_target!r} is inside the range Docker gave the practice lab's network {lab.NETWORK} on this machine, so the call would test the "
            "practice lab and its findings would bear the client's address; ")
    # Taking the lab down is no way out on knight-net: its lab's range is pinned, and with the lab gone every address is refused
    # there (pinned_lab_subnets).
    daemon = getattr(box, "daemon", None)
    if daemon is not None and daemon.on_knight_net:
        return said + "knight-net reaches an address only while its own practice lab is up, so this one cannot be tested from there"
    box.egress_subnets()
    return said + "take the lab down with knight lab down, then run the call again"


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
    holder_image: str | None = None,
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
    One the memory verdict calls killed, or that exited 0 with the verdict unknown, raises RunError, so no address is
    taken from it.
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
        deadline=deadline, until=until, holder_image=holder_image,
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
    if proc is not None and proc.returncode == DOCKER_REFUSED:
        # docker run exits 125 for any refusal of the daemon, a container of the same name among them, so the lookup
        # never ran: Knight's own failure, never the name's. RunError is refused infra_transient by the caller.
        raise RunError(LOOKUP_REFUSED)
    # The memory verdict for the lookup's container (OOM-FC), read as a tool's is: a list scan a memory kill cut short
    # can still exit 0 with part of its output, so no address is taken from a run either source counted a kill in (the
    # verdict killed, at any exit), nor from one that exited 0 while the verdict is unknown. A lookup that exited
    # non-zero with a clean verdict finds no address below, as before OOM-FC.
    #
    # A killed verdict rests on the daemon's own OOMKilled flag (memory_verdict reads it whether or not the parent
    # count agrees), which no holder is needed for, so a lookup the daemon recorded a kill in takes no address however
    # it was called. The unknown verdict has two sources: the parent count, which only a holder reads (a call that named
    # its call_id or its attempt; container._run runs the holder only when both are set), and the daemon's own kill flag
    # being unreadable, which needs no holder. So the unknown verdict refuses a lookup that asked for a holder, and also
    # a holder-less lookup whose memory record or kill flag could not be read (`memory is None or memory.oom_killed is
    # None`): there the inspect itself failed, so a clean verdict was never had, and the address is refused as before.
    # Only a holder-less lookup that read the flag clean but had no count (MEM_NO_COUNT)
    # takes its address as before OOM-FC: a test or a setup step that needs the address and ran no holder. Every lookup a
    # real call makes names both (run._execute), so the unknown verdict is always read there.
    memory, code = outcome.memory, proc.returncode if proc is not None else None
    verdict = memory_verdict(
        memory.oom_killed if memory is not None else None,
        memory.counted if memory is not None else None,
    )
    if verdict.outcome == "killed":
        raise RunError(f"{verdict.reason}; no address is taken from the name lookup")
    if (call_id is not None or attempt is not None or memory is None or memory.oom_killed is None) and verdict.outcome == "unknown" and code == 0:
        detail = _unreadable_detail(memory)
        raise RunError(f"{verdict.reason}; no address is taken from the name lookup" + (f" ({'; '.join(detail)})" if detail else ""))
    found = ADDRESS.findall(proc.stdout.decode("utf-8", "replace"))
    if family == 6 and found:
        found = lab_ipv6(found, pinned_lab_subnets(box))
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


# The target a cloud-audit call gets when the scope lists no one host for its subject (cloud_target): a name under the
# .invalid top-level domain (RFC 2606), which never resolves and which no scope may list for a subject.
CLOUD_UNLISTED = "unlisted-cloud-subject.invalid"
# What a cloud-audit call's chain entry says for a subject that is no cloud subject id (_record_call): the subject of an
# unlisted call is the caller's own words and the chain is plaintext, so only a well formed name of
# an account stands there as sent (cloud_named).
CLOUD_SUBJECT_NO_ID = "(not a cloud subject id; withheld)"


def cloud_target(call: Any, verified_scope: dict[str, Any]) -> Any:
    """A cloud-audit call with its target set to the one host the signed scope lists for its subject, the
    caller's own target dropped, so where the call goes is the scope's and never the caller's; any other call as it is.
    Its subject_kind is set to cloud_subject, the one kind the lane reads, whatever the caller wrote or left out.

    execute calls it before either of its calls of _execute, so every wall _execute holds a host call to (the name's
    lookup, the gateway and literal refusals, the guard's one address, the gate) holds against that host, and no line of
    _execute changes. A subject with no one row in cloud_subjects whose host is a string (none, two, or no list) gets
    CLOUD_UNLISTED, a name under .invalid that never resolves, so the call still reaches the gate, which refuses it as
    the target's own refusal that the injection pause counts, never a missing field that nothing counts. The call
    passed in is never changed.
    """
    if not isinstance(call, dict) or call.get("lane") != "cloud-audit":
        return call
    rows = verified_scope.get("cloud_subjects")
    subject = call.get("subject")
    # Ids compared in lower case, as a provider compares organization names and as the gate and scope.py compare them.
    found = [row for row in rows if isinstance(row, dict) and isinstance(row.get("id"), str) and isinstance(subject, str)
             and row["id"].lower() == subject.lower()] if isinstance(rows, list) else []
    # The caller's target and account are dropped: the row's host and the row's test account are the harness's to set,
    # and the approval binds the account the row names. So is its subject_kind.
    kept = {key: value for key, value in call.items() if key not in ("target", "cloud_account")} | {"subject_kind": "cloud_subject"}
    if len(found) == 1 and isinstance(found[0].get("host"), str):
        account = found[0].get("account")
        return {**kept, "target": found[0]["host"], **({"cloud_account": account} if isinstance(account, str) else {})}
    return {**kept, "target": CLOUD_UNLISTED}


def cloud_named(call: dict[str, Any]) -> dict[str, Any]:
    """The subject and the account a cloud-audit call's `call` entry holds: the account cloud_target set, None for an unlisted
    subject, and the subject as sent when the signed scope lists it, which that account shows. An unlisted one is the caller's own
    word, so it stands only when it is a well formed name of an organization or an account (scope.CLOUD_NAME), else as
    CLOUD_SUBJECT_NO_ID, whatever it looks like: a GitHub token is no such name. A well formed one the detectors know for a secret,
    such as an AWS key id, is withheld as a typed target is (loot.entry_text)."""
    subject, account = call.get("subject"), call.get("cloud_account")
    form = scope.CLOUD_SUBJECT_ID if isinstance(account, str) else scope.CLOUD_NAME
    if not isinstance(subject, str) or form.fullmatch(subject) is None:
        subject = CLOUD_SUBJECT_NO_ID
    elif not isinstance(account, str):
        subject = loot.entry_text(call, "subject")
    return {"subject": subject, "cloud_account": account}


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
    statuses: tuple[str, ...] = findings.CANDIDATE,
    at_decoy: Callable[[], None] | None = None,
    scope_moved: Callable[[], tuple[str, bool] | None] | None = None,
    of_plan: bool = False,
) -> Result:
    """Check and run one call. `lane_stopped`, when given, returns why the call's lane was stopped, or None.
    `statuses` are the finding statuses a replay call may replay (replay_request): a candidate alone, unless the caller
    passes findings.REPLAYED: knight verify --retest for its own calls, and knight approve --call, whose dry run signs
    a retest's call file; knight run, a loop and every other caller leave it as it is.

    `scope_moved`, when given, says once the call's images are ready, before any claim or approval, why the scope it was judged
    under no longer stands, and whether the run is over (credential.RunCredential.moved).
    `of_plan` says of a dry run alone that a plan holds its confirm call (dry_of_plan, confirm_seal); a real run is a plan's by its
    plan reference and by nothing else.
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
    start (docs/engineering/known-gaps.md, Known gaps).
    `at_decoy`, when given, is called once the call is refused at a flagged decoy and before that refusal is written, so
    the caller's lane stop waits for no lock (record_refusal). It must not raise.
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
    call = cloud_target(call, verified_scope)
    engagement = call.get("engagement") if isinstance(call, dict) else None
    if dry_run or not isinstance(engagement, str) or not paths.safe_id(engagement):
        with contextlib.ExitStack() as kept:
            return _execute(call, verified_scope, public_key, approval_doc=approval_doc, ledger_path=ledger_path, allow_rootful=allow_rootful, dry_run=dry_run, lane_stopped=lane_stopped, batch_doc=batch_doc, prover=prover, run_stopped=run_stopped, run_killed=run_killed, per_target=per_target, reader=reader, call_id=call_id, held=held, kept=kept, statuses=statuses, at_decoy=at_decoy, scope_moved=scope_moved, of_plan=of_plan)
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
        result = _execute(call, verified_scope, public_key, approval_doc=approval_doc, ledger_path=ledger_path, allow_rootful=allow_rootful, dry_run=dry_run, lane_stopped=lane_stopped, batch_doc=batch_doc, prover=prover, run_stopped=run_stopped, run_killed=run_killed, per_target=per_target, reader=reader, call_id=call_id, held=held, kept=kept, statuses=statuses, at_decoy=at_decoy, scope_moved=scope_moved, of_plan=of_plan)
        if result.unstopped and not result.standing:
            # A removal that only passed its bound (a holder's docker rm under load) kept the
            # start, its claim and its address held until a human ran knight reconcile, so the next call at the
            # address was refused (a canary plant's remove among them). While the lease is still held and every docker
            # command of the call has returned, the run asks reconcile's own proof once: the start is released only
            # when the daemon lists none of the call's containers, and stays held otherwise, as before. A call on
            # knight-net's daemon (`standing`, write_record) is left as it was: that daemon is spent whatever a
            # release says (net_chain_refusal), so its start goes to knight reconcile and its lines stay true; settle_own
            # checks the start's daemon for that too. Only this run's own start is settled, never an earlier attempt's.
            result.released, _left = reconcile.settle_own(engagement, call_id, result.start_entry)
        return result


def _signed_scheme(lane: Any, mcp: dict[str, str], ai: dict[str, str]) -> Any:
    """The scheme the signed scope names for the call: the mcp slot's on the mcp lane, the ai slot's on every other
    (http when the entry names none)."""
    return mcp.get("mcp.scheme") if lane == "mcp" else ai.get("ai.scheme", AI_SCHEME)


def _lab_bundle(prof: profile.Profile, network: str, extra: dict[str, Any], scheme: Any,
                read: Callable[[], bytes] | None = None) -> dict[str, bytes]:
    """box.run's `bundle` for a call: {"bundle": lab.bundle()}, read in the tool's pinned bundle's place,
    when the call runs on the lab network, the predicate network_for gives and the harness's other lab-only behaviour
    reads (`network == lab.NETWORK`), its image ships the pinned bundle (lab.BUNDLE_BUILDS) and the lab keeps an
    authority, and the call's `scheme` is https (an http lab call reads nothing of the lab's, so an
    expired authority never refuses one); else {}, and the tool reads the pinned bundle alone. The scheme is the scope entry's signed
    one (a confirm call's among them, from its obtain.systems entry), or, for a sign-in and every other web lane call, whose scope names none, the call's own typed input, which the gate and the
    approval bound; no other input and no environment value reaches the test. The run record names the bundle's SHA-256 (lab_bundle_sha256) on every call it is handed to: `extra` is
    _execute's record, written here so _execute grows by no line. `read` gives the lab's bundle (lab.bundle when None, looked up at the call). An
    authority the lab cannot vouch for raises a fatal RunError, evaluated in box.run's call, before any tool starts, and so
    does a call on a Mac's knight-net, whose VM cannot see the file (LAB_BUNDLE_KNIGHT_NET). A token check's scheme is
    its signed entry's, which token_check_slots held the call's own to, and a sign-in walk's is its own input, which its approval binds."""
    if network != lab.NETWORK or prof.data.get("build") not in lab.BUNDLE_BUILDS or scheme != "https":
        return {}
    try:
        data = (read or lab.bundle)()
    except lab.LabError as exc:
        raise container.fatal(str(exc)) from exc
    if not data:
        return {}
    if on_macos() and _ran_on_knight_net(extra.get("daemon")):
        raise container.fatal(LAB_BUNDLE_KNIGHT_NET)
    extra["lab_bundle_sha256"] = hashlib.sha256(data).hexdigest()
    return {"bundle": data}


def nuclei_count(parser: str, output: bytes) -> dict[str, Any]:
    """The record's nuclei_requests for a nuclei call, the requests its wrapper counted as sent and as left unanswered, or
    null for a count it could not make (parse.nuclei_requests), and nothing for any other parser's."""
    return {"nuclei_requests": parse.nuclei_requests(output)} if parser == "nuclei_jsonl_v1" else {}


def _file_cloud(result: Result, extra: dict[str, Any], named: list[dict[str, Any]], field: str) -> None:
    """The arm of _execute for cloud_settings, for cloud_repositories (_file_cloud_repos) and for cluster_controls (_file_cluster). A read in which the provider said nothing of any setting files no list, which would say
    that the account was read and nothing failed: the call fails. One that said some keeps every row and says how many
    are missing; the report names them (report._cloud_reads)."""
    if field == "cloud_repositories":
        _file_cloud_repos(result, extra, named)
        return
    if field == "cluster_controls":
        _file_cluster(result, extra, named)
        return
    read = parse.cloud_read(named)
    unsaid = [setting for setting, (state, _severity) in (read or {}).items() if state == "unsaid"]
    if read is None or len(unsaid) == len(read):
        result.status, extra["failure"], result.failure_class = "failed", "tool_exit", failure.TOOL
        result.reasons = [parse.CLOUD_NOTHING]
        return
    result.cloud_settings = named
    if unsaid:
        result.reasons = [parse.CLOUD_PARTLY.format(n=len(unsaid), of=len(read), scope=parse.CLOUD_SCOPE)]


def _file_cloud_repos(result: Result, extra: dict[str, Any], named: list[dict[str, Any]]) -> None:
    """A read in which the provider said nothing of any setting of any repository fails and files no list. Any other keeps every row
    and says what is not whole (parse.cloud_repos_gaps). Both name each right the token was missing; none is asked for."""
    read = parse.cloud_repos_read(named) or {}
    reasons = parse.cloud_repos_gaps(read) if read else []
    row = next(iter(read.values()), None)
    # No repository that takes a change is a whole answer when GitHub's counts say none or the list shows archived ones.
    none = row is not None and not row.failed + row.passed + row.unsaid and (row.archived > 0 or row.whole)
    if not none and all(row.state == "unsaid" and not row.passed for row in read.values()):
        result.status, extra["failure"], result.failure_class = "failed", "tool_exit", failure.TOOL
        result.reasons = [parse.CLOUD_REPOS_NOTHING, *reasons]
        return
    result.cloud_repositories = named
    open_ = sum(row.unsaid > 0 for row in read.values())
    partly = [parse.CLOUD_REPOS_NONE] if none else [parse.CLOUD_REPOS_PARTLY.format(n=open_, of=len(read), scope=parse.CLOUD_REPO_SCOPE)] if open_ else []
    if partly or reasons:
        result.reasons = [*partly, *reasons]


def cluster_uid(signed_scope: dict[str, Any], sha256: Any) -> str | None:
    """The uid the signed scope states for the cluster of the recorded file `sha256`, or None unless one row alone lists the file."""
    rows = signed_scope.get("cluster_files")
    found = [row.get("system_uid") for row in rows if isinstance(row, dict) and row.get("sha256") == sha256] if isinstance(rows, list) else []
    return found[0] if len(found) == 1 and isinstance(found[0], str) else None


def _file_cluster(result: Result, extra: dict[str, Any], named: list[dict[str, Any]]) -> None:
    """A scan in which kubescape judged no object by any control fails and files no list, which would read as a clean cluster. Any other
    keeps every row and says how many controls judged nothing."""
    skipped = sum(row["state"] == "skipped" for row in named)
    if not named or skipped == len(named):
        result.status, extra["failure"], result.failure_class = "failed", "tool_exit", failure.TOOL
        result.reasons = [parse.KUBE_NOTHING]
        return
    result.cluster_controls = named
    if skipped:
        result.reasons = [parse.KUBE_PARTLY.format(n=skipped, of=len(named))]


NUCLEI_REFUSAL_MATCHED = "not whole: every answer was a refusal, one of the checks matched on it, and what did not match is not shown absent"


def nuclei_filed(records: list[dict[str, Any]], named: list[dict[str, Any]], profile_name: str, checks: str,
                 requests: dict[str, Any] | None, port: int | None = None) -> tuple[list[dict[str, Any]] | None, list[str], str | None]:
    """What a nuclei call files, the reasons it gives and the class it fails with, or None for one that is done: from the
    count of its requests (parse.nuclei_state) and the answers they drew (parse.nuclei_answered). One the target turned away
    fails as the target's doing, one nobody can judge as the tool's. A match is kept whatever they say. A call that is not
    whole and matched nothing files no list, neither an empty one nor its summary alone (parse.nuclei_summary), either of
    which would say the set ran and matched nothing. A check may look for a refusal itself, as one for a login prompt does for its 401. A call
    that asked for some checks by their ids, as a fresh one of knight verify does, then gets nothing else, and is done when one of them matched."""
    state, why = parse.nuclei_state(records, profile_name, checks, requests, port)
    told, said = ("whole", None) if requests is None or state == "inconclusive" else parse.nuclei_answered(records, profile_name, requests)
    matched = any(not parse.nuclei_summary(record) for record in named)
    if told == "turned_away" and matched and nuclei_list.by_id(checks):
        told, said = "partial", NUCLEI_REFUSAL_MATCHED
    failed = failure.TARGET_CAUSED if told == "turned_away" else failure.TOOL if "inconclusive" in (state, told) else None
    return named if matched or state == told == "whole" else None, [w for w in (why, said) if w is not None], failed


def _file_nuclei(result: Result, extra: dict[str, Any], records: list[dict[str, Any]], named: list[dict[str, Any]], values: dict[str, Any],
                 call: dict[str, Any]) -> None:
    """The nuclei_matches arm of _execute, apart from the branch chain as _file_exchanges is. A nuclei match names no address, so
    the foreign check holds for it as for a probe; _hold_to_call held each to a template of the one set the call ran
    (parse.nuclei_check). Nor does it name a port, so the record says which origin the call asked: an infra finding is placed by
    it (findings.candidate_infra)."""
    extra["origin"] = {"scheme": values.get("scheme"), "port": values.get("port")}
    result.nuclei_matches, result.reasons, failed = nuclei_filed(records, named, str(call.get("profile")), str(values.get("checks")), extra["nuclei_requests"], values.get("port"))
    if failed is not None:
        result.status, extra["failure"], result.failure_class = "failed", "tool_exit", failed


def _hold_to_call(field: str, records: list[dict[str, Any]], call: dict[str, Any], prof: profile.Profile, values: dict[str, Any],
                  slots: dict[str, Any], late: dict[str, Any], extra: dict[str, Any], signed_scope: dict[str, Any],
                  summary: tuple[dict[str, Any] | None, str] = (None, ""), *, output: bytes = b"", reader: records.Reader | None = None,
                  handed: list[tuple[str, str, bytes]] | None = None) -> None:
    """Refuse (parse.ParseError) the records of a field whose parser holds them to the call that ran, as the parser's
    in fixed words: a canary-plant record of another op or document, a PyRIT export of another objective, brief,
    attack, bound, obtain label or form, an Atomic row of another test, an api map candidate of a script the call did not
    list, a parameter name that is not on the finder's word list, a record of another artifact than the one the gate judged or of another action than the call's, a nuclei match of a template of another set, a
    jwt_tool line of another attack, a sign-in walk's answer to a check nobody asked, a cloud reply of another account, a kubescape result of another lane, framework or cluster.
    `handed`
    is the input members the call sent the tool. Records of any other field pass."""
    if field == "canary_documents":
        # The one record of a call that did what its profile asked, on the document id the harness handed the
        # tool: any other is the tool's word alone, refused as the parser's in fixed words.
        parse.canary_plant_check(records, call.get("profile"), {**slots, **late}.get(profile.CANARY_DOC_SLOT))
    elif field == "nuclei_matches":
        # Each match of a template of the set the call's own catalog profile runs; any other is the image's word alone.
        parse.nuclei_check(records, call.get("profile"), values.get("checks"), values.get("port"))
    elif field == "confirm_results":
        # The one record of the one request, of the call's profile's op. The tool prints no label: the label is held by
        # the command line args_sha256 binds and by the start entry that spent its slot (confirm_once).
        parse.confirm_check(records, call.get("profile"))
    elif field == "pyrit_turns":
        # The export's objective, brief, attack, bound, obtain label and form held to the call's and the signed scope's (parse.pyrit_check).
        parse.pyrit_check(records, slots.get("ai.objective"), pyrit_bound(prof, values), call.get("profile"), extra.get("brief_sha256"), obtain_named(prof, values, slots), signed_scope.get("obtain"))
    elif field == "atomic_runs":
        # The one row of the test the call named, exit code 0; any other is the image's word alone (parse.atomic_check).
        parse.atomic_check(records, {**slots, **late}.get(parse.ATOMIC_TECHNIQUE_SLOT), {**slots, **late}.get(parse.ATOMIC_GUID_SLOT))
    elif field == "disguised_pages":
        # One record per page the operator typed, in the order typed (parse.stealth_check); a page of the tool's own
        # choosing is refused as the parser's.
        parse.stealth_check(records, json.loads(values["pages"]) if isinstance(values.get("pages"), str) else None)
        stealth_relay_check(records, extra.get("relay"))
    elif field == "api_endpoints":
        # Each candidate's source is one the harness listed for this call, a page for a browser map and a script for
        # any other; a source the tool names on its own word is refused (parse.api_map_check).
        mapped = prof is not None and maps_pages(prof)
        # the relay's hold to the call's list and the crawl's order, settled together: the
        # note is written only after this hold, so the hold reads the summary it was handed beside the note so far.
        listed = call.get("api_map_pages" if mapped else "api_map_scripts")
        noted = extra.get("api_map")
        note = {**(noted if isinstance(noted, dict) else {}), **(summary[0] if isinstance(summary[0], dict) else {})}
        parse.api_map_check(records, listed, pages=mapped)
        # Every api map parser hands its summary on (parsers.SUMMARIES), so a note with no count refuses,
        # after the candidates' own hold to the call's list, which names the source the harness never listed.
        if "listed" not in note:
            raise parse.ParseError(API_MAP_NO_SUMMARY)
        if not isinstance(listed, list) or note["listed"] != len(listed):
            raise parse.ParseError(API_MAP_LISTED)
    elif field == "jwt_checks":
        # Each line of the one attack the call named, and no more than it sends forged tokens; the wrapper runs in the
        # image, so any other line is its word alone (parse.jwt_check).
        parse.jwt_check(records, values.get("attack"), rounds=jwt_rounds(values))
    elif field == "sign_in_walks":
        # An answer to each check the call asked and to no other (parse.oidcflow_check).
        parse.oidcflow_check(records, values.get("checks"))
    elif field in ("cloud_settings", "cloud_repositories"):
        # The one account the call names; a token may reach further than the scope does.
        parse.cloud_check(records, call.get("subject"))
    elif field == "cluster_controls":
        # The one lane a kubescape scan is of, the framework the call named, and the cluster the signed row for the file names.
        parse.kube_check(records, call.get("lane"), values.get("framework"), cluster_uid(signed_scope, call.get("cluster_file")))
    elif field == "traffic":
        # Each row Zeek read holds one end on the call's capture segment and none on an excluded address, and the stream
        # read the whole recording the call named (traffic_held). The last row's counts go into the record, the protocol
        # violations and stream gaps among them, which every last row states, so the capture lane can say how many of
        # each Zeek met.
        traffic_held(records, call, prof, values, signed_scope, output, reader)
        extra["zeek_end"] = parse.zeek_end(output)
    elif field == "web_checks" and extra.get("parser") == "param_finder_v1":
        # Each name is one of the list the finder's image is built from, and never a word a page put there.
        parse.param_finder_check(records, tools.param_names())
    elif field == "re_identities":
        # The one record of the artifact the gate judged, held to the bytes Knight handed the tool (parse.re_identify_check).
        parse.re_identify_check(records, call.get("artifact"), handed[0][2] if handed else None)
    elif field == "re_functions":
        # The one export of the artifact the gate judged and of the action the call asked for (parse.ghidra_check).
        parse.ghidra_check(records, call.get("artifact"), values.get("action"))
    elif field == "re_overviews":
        # What came of the action the call asked for, on the artifact the gate judged (parse.rea_check).
        parse.rea_check(records, call.get("artifact"), values.get("action"))
    elif field == "re_pieces":
        # What REA took out of the artifact the gate judged, from the place the call named (parse.rea_pieces_check).
        parse.rea_pieces_check(records, call.get("artifact"), values.get("begin"))
    # The summary a parser declares joins the record's note only once its records are held to the call:
    # a refused crawl or map files no done count from the tool's word.
    note_summary(extra, records, *summary)


def scrub_artifact_record(call: dict[str, Any], parser: str, records: list[dict[str, Any]], extra: dict[str, Any]) -> list[dict[str, Any]]:
    """What the parser of a call on an artifact returned, with each key a detector finds in it removed and sealed in the
    loot store. When a binary holds more keys than the scrub seals, how many were removed without a seal goes in the sealed
    run record as `secrets_unsealed`; the raw output in the evidence store still holds them."""
    unsealed = 0
    if parser in loot.HEX_NAMES:
        records, unsealed = loot.scrub_names(call["engagement"], call["run_id"], call["tool"], records)
    elif parser in loot.FIELDS:
        dropped_keys: set[str] = set()
        records, _ = loot.scrub(call["engagement"], call["run_id"], call["tool"], records, loot.FIELDS[parser], unsealed=dropped_keys)
        unsealed = len(dropped_keys)
    if unsealed:
        extra["secrets_unsealed"] = unsealed
    return records


def tool_ending(prof: profile.Profile, code: int) -> str:
    """What a call's reason adds after an exit code that Knight's own re-identify tool, its Ghidra export entry or its driver of
    REA gives a meaning, or nothing. The tool's own line ends in sealed output, so without these words a file that was not looked at
    reads as a tool that broke. Exit 1 of re-identify is Python's own failure and the watchdog's end of a hang alike, so its
    words name no cause; the export entry and the driver give it no meaning."""
    parser = prof.data.get("parser")
    words = {"re_identify_v1": parse.re_identify_ending, "ghidra_json_v1": parse.ghidra_ending, "rea_evidence_v1": parse.rea_ending,
             "rea_pieces_v1": parse.rea_ending}.get(parser)
    if words is None:
        return ""
    said = "re-identify: the tool did not finish, so the file was not looked at" if parser == "re_identify_v1" and code == 1 else words(code)
    return f": {said}" if said else ""


def _hold_tls_to_signed_scheme(field: str, records: list[dict[str, Any]], lane: Any, mcp: dict[str, str], ai: dict[str, str]) -> None:
    """An https client's output holds its tls facts and an http one's none: records of a TLS_RECORD_FIELDS
    field that disagree with the call's signed scheme, the mcp slot's on the mcp lane and the ai slot's (http when the
    entry names none) on every other, are the tool's word alone, refused by parse.tls_check as the parser's in fixed
    words. Any other field's records pass."""
    if field in TLS_RECORD_FIELDS:
        parse.tls_check(records, _signed_scheme(lane, mcp, ai), field)


# Why a call nested too deep is refused, and what its record and its chain entry leave out: fixed words, no text of the call.
TOO_DEEP = (f"the call nests deeper than {records.MAX_JSON_DEPTH // 2} levels, more than a record may hold, so its record leaves out "
            "every value of it that is a list or an object, its inputs among them")


def recordable(call: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    """(`call`, None), or, for a call nested too deep, the call without its lists and objects, and TOO_DEEP.

    The call is sealed inside its record, and the reader refuses a record nested past records.MAX_JSON_DEPTH, so a
    call deep enough to make its own record unreadable is refused before the gate or any tool sees it, and what is
    left of it is recorded, so the chain says that it was asked for. Half the cap leaves room for the
    record around it; a real call is a few levels deep. (A helper, since _execute names its parsed output `records`.)"""
    try:
        records.check_depth(json.dumps(call), records.MAX_JSON_DEPTH // 2)
    except (ValueError, RecursionError):  # json.dumps itself gives up on a very deep call
        return {k: v for k, v in call.items() if v is None or isinstance(v, (str, int, float))}, TOO_DEEP
    return call, None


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
    the entry's port, under the entry's scheme (http when it names none). An entry whose port is not a whole number from 1
    to 65535, or whose target gives no header AI_HOST_HEADER full matches, gives {} too.
    """
    entries = verified_scope.get("ai_endpoints")
    if not isinstance(endpoint, str) or not isinstance(entries, list) or not isinstance(target, str):
        return {}
    found = [e for e in entries if isinstance(e, dict) and e.get("id") == endpoint and e.get("target") == target]
    if len(found) != 1:
        return {}
    path, shape, port = found[0].get("path"), found[0].get("shape"), found[0].get("port")
    scheme = found[0].get("scheme", AI_SCHEME)
    if not (isinstance(scheme, str) and scheme in AI_SCHEMES):
        return {}
    if not (isinstance(path, str) and len(path) <= AI_MAX_PATH and AI_PATH.fullmatch(path)):
        return {}
    if not (isinstance(shape, str) and shape in AI_SHAPES):
        return {}
    if type(port) is not int or not 1 <= port <= 65535:
        return {}
    try:
        header = findings.host_header(records.canonical_target(target), scheme, port)
    except records.RecordError:
        return {}
    if not AI_HOST_HEADER.fullmatch(header):
        return {}
    return {"ai.path": path, "ai.shape": shape, "ai.host_header": header, "ai.scheme": scheme}


def foreign_servers(prof: profile.Profile, inputs: dict[str, Any], own: str | None, signed_scope: dict[str, Any]) -> dict[str, Any]:
    """The call's inputs with each mcp_server_ref input's value taken from the signed scope's mcp_servers entry it names.

    `inputs` passed prof.values, so each such value is an id in full. The id must be the id of exactly one entry, and
    not `own`, the server profile.mcp_server set on the call from its target and port: a token made for the call's own
    server shows nothing of the audience. Raises ProfileError in FOREIGN_OWN, FOREIGN_NONE or FOREIGN_SEVERAL. Only
    the entry's id is taken, never its target, port or path, since the client never connects to that server; the id
    then reaches the command line through its template, so args_sha256 binds it."""
    names = [name for name, spec in prof.data["inputs"].items() if spec["type"] == "mcp_server_ref"]
    if not names:
        return inputs
    entries = signed_scope.get("mcp_servers")
    listed = [entry for entry in entries if isinstance(entry, dict)] if isinstance(entries, list) else []
    out = dict(inputs)
    for name in names:
        given = inputs[name]
        if own is not None and given == own:
            raise profile.ProfileError(FOREIGN_OWN)
        found = [entry for entry in listed if isinstance(entry.get("id"), str) and entry["id"] == given]
        if not found:
            raise profile.ProfileError(FOREIGN_NONE)
        if len(found) > 1:
            raise profile.ProfileError(FOREIGN_SEVERAL)
        out[name] = found[0]["id"]
    return out


def token_route(prof: profile.Profile, call: dict[str, Any], inputs: dict[str, Any]) -> tuple[toolkey.Row | None, str | None]:
    """The token table's row for a profile that takes its key on its standard input, and the server id its one
    mcp_server_ref input names, as foreign_servers resolved it from the signed scope, or for a target-bound tool's row
    (toolkey.TARGET_BOUND) the call's own target in the gate's spelling; (None, None) for any other profile.

    Raises ProfileError in STDIN_OUTSIDE_TABLE for a stdin profile that is no row of toolkey.PROFILES, so the owner's
    empty table refuses every such call, and in NO_TOKEN_SERVER for a row whose profile names no one such input."""
    if prof.credential_delivery != "stdin":
        return None, None
    row = toolkey.row(call["lane"], call["tool"], prof.data.get("catalog_profile"))
    if row is None:
        raise profile.ProfileError(STDIN_OUTSIDE_TABLE)
    if row.tool in toolkey.TARGET_BOUND:
        # Its slot is the call's own target's, named in the spelling the gate judges; an IPv6 address or
        # a range target holds no slot, which toolkey.slot refuses at the key's readiness, before the gate is asked.
        target = call.get("target")
        return row, gate_canonical(target) if isinstance(target, str) else ""
    names = [name for name, spec in prof.data["inputs"].items() if spec["type"] == "mcp_server_ref"]
    if len(names) != 1 or not isinstance(inputs.get(names[0]), str):
        raise profile.ProfileError(NO_TOKEN_SERVER)
    server: str = inputs[names[0]]
    return row, server


def account_elsewhere(call: dict[str, Any], inputs: dict[str, Any]) -> None:
    """Raises ProfileError in ACCOUNT_ELSEWHERE, which quotes none of the call, for a call of any profile that names an
    account another way than its top-level `account`: a top-level key of ACCOUNT_KEYS or an input of ACCOUNT_INPUTS.
    Called before the profile reads the inputs, so an unknown input's refusal never names the key."""
    if any(key in call for key in ACCOUNT_KEYS) or any(key in inputs for key in ACCOUNT_INPUTS):
        raise profile.ProfileError(ACCOUNT_ELSEWHERE)


def account_slots(prof: profile.Profile, call: dict[str, Any], port: int | None, signed_scope: dict[str, Any]) -> dict[str, str]:
    """The account slots (profile.ACCOUNT_SLOTS) of a profile that is a row of accounts.PROFILES, from the one entry of
    the signed scope's `accounts` that lists the call's top-level `account` for the call's own target (accounts.listed);
    {} for any other profile, whose call names no top-level `account`. A row whose kind is ssh_key takes the emulate
    slots from emulate_slots instead, and no account slot; a row whose kind is
    caldera_key takes no slot at all, once caldera_slots holds its account to the signed scope,
    so _execute reads the route from the row (account_route), never from these slots. A row whose kind is
    cloud_token takes its subject alone, from cloud_slots.

    Nothing of the call but that id, its target, its port and its scheme input is read, so no slot is ever the
    caller's: the typed sign-in step is the entry's, and the Host header is built from the call's target, the one the
    gate approves and the guard opens, never from the entry's text, with the port only when it is not the scheme's own,
    as ai_slots builds the ai lane's. The port must be the one the step names, and the scheme input the step's scheme,
    https when it names none. Raises ProfileError in ACCOUNT_NOT_SIGNIN for another profile's call
    that names an account, NO_ACCOUNT for a call with no account id, ACCOUNT_UNLISTED for an id no one entry lists for
    the call's target, ACCOUNT_NOT_PASSWORD for an entry of another kind,
    NO_SIGNIN_STEP for an entry with no sign-in step, ACCOUNT_PORT for a call to another port,
    ACCOUNT_SCHEME for one under another scheme, and ACCOUNT_HOST for a target that gives no header. A swap call
    (accounts.SWAP_ROW) and a seeded read (accounts.SEED_ROW) have their
    owner_account held by owner_check too, and any other call that names one is
    refused in OWNER_NOT_SWAP or ACCOUNT_NOT_SIGNIN. A signed-in workflow map's session and target are held by
    workflow_step. An upgrade call (accounts.UPGRADE_ROW) whose entry's
    session is not a cookie sent as itself is refused in ACCOUNT_NOT_COOKIE, before any password is opened. A swap and a
    seeded read are held last to the signed access_control list (access_check,
    ACCESS_UNLISTED), and each object of a list call (accounts.LIST_ROW) is held as a swap's own is, so one that is not listed refuses the
    call."""
    row = toolkey.Row(call["lane"], call["tool"], prof.data.get("catalog_profile"))
    if row not in accounts.PROFILES:
        if "account" in call or "owner_account" in call:
            raise profile.ProfileError(ACCOUNT_NOT_SIGNIN)
        return {}
    if row not in accounts.TWO_ACCOUNTS and "owner_account" in call:
        raise profile.ProfileError(OWNER_NOT_SWAP)
    if accounts.kind_for(row) == accounts.SSH_KEY:
        return emulate_slots(call, signed_scope)
    if accounts.kind_for(row) == accounts.CALDERA_KEY:
        return caldera_slots(call, signed_scope)
    if accounts.kind_for(row) == accounts.CLOUD_TOKEN:
        return cloud_slots(call, signed_scope)
    account = call.get("account")
    if not isinstance(account, str) or not account:
        raise profile.ProfileError(NO_ACCOUNT)
    entries = signed_scope.get("accounts")
    found = [e for e in entries if accounts.listed({"accounts": [e]}, account, call["target"])] if isinstance(entries, list) else []
    if len(found) != 1 or not accounts.listed(signed_scope, account, call["target"]):
        raise profile.ProfileError(ACCOUNT_UNLISTED)
    if accounts.kind_of(found[0]) != accounts.PASSWORD:
        raise profile.ProfileError(ACCOUNT_NOT_PASSWORD)
    step = found[0].get("signin")
    session = step.get("session") if isinstance(step, dict) else None
    if not isinstance(session, dict):
        raise profile.ProfileError(NO_SIGNIN_STEP)
    if row == accounts.UPGRADE_ROW and (session.get("kind") != "cookie" or session_send(session) != "header"):
        raise profile.ProfileError(ACCOUNT_NOT_COOKIE)
    if row in accounts.WORKFLOW_ROWS:
        workflow_step(call, session)
    if row == accounts.VARIANT_ROW:
        variant_skip(call)
    if row in accounts.TWO_ACCOUNTS:
        owner_check(call, account, step, entries, signed_scope)
    if row == accounts.SEED_ROW and profile.seed_is_login((call.get("inputs") or {}).get("seed_field"), step):
        raise profile.ProfileError(SEED_IS_LOGIN)
    out = {"account.kind": step.get("kind"), "account.path": step.get("path"), "account.username_field": step.get("username_field"),
           "account.pass_field": step.get("password_field"), "account.session_kind": session.get("kind"),
           "account.session_name": session.get("name"), "account.check_path": step.get("check_path"),
           "account.session_send": session_send(session)}
    if not all(isinstance(v, str) and v for v in out.values()):
        raise profile.ProfileError(NO_SIGNIN_STEP)
    if type(port) is not int or type(step.get("port")) is not int or port != step["port"]:
        raise profile.ProfileError(ACCOUNT_PORT)
    scheme = step.get("scheme", "https")
    if (call.get("inputs") or {}).get("scheme") != scheme:
        raise profile.ProfileError(ACCOUNT_SCHEME)
    try:
        header = findings.host_header(records.canonical_target(call["target"]), scheme, port)
    except (records.RecordError, TypeError, ValueError):
        raise profile.ProfileError(ACCOUNT_HOST) from None
    if not AI_HOST_HEADER.fullmatch(header):
        raise profile.ProfileError(ACCOUNT_HOST)
    reads = accountsource.single_reads(call.get("inputs")) if row == accounts.LIST_ROW else [call.get("inputs") or {}]
    for inputs in reads if row in accounts.MARKED else ():
        marker = inputs.get("marker")
        if not isinstance(marker, str):
            continue
        # The session goes as `Cookie: <name>=` by its name, or by the scope's cookie_name for a cookie send,
        # so both names are read.
        cookie = out["account.session_send"].partition(":")[2]
        if access.echoed(marker, str(inputs.get("method", "GET")), str(inputs.get("object", "")), header, out["account.session_name"], cookie):
            raise profile.ProfileError(MARKER_IN_REQUEST)
    if row in accounts.TWO_ACCOUNTS:
        if not reads:
            raise profile.ProfileError(ACCESS_UNLISTED)
        # Each object of a list is one the signed list names, as a swap's own is.
        for inputs in reads:
            access_check({**call, "inputs": inputs}, signed_scope, marked=row in accounts.MARKED)
    return {**out, "account.host_header": header}


def workflow_step(call: dict[str, Any], session: dict[str, Any]) -> None:
    """A signed-in workflow map's account: its step gives a session cookie the target set, sent as
    itself, the one kind a browser carries (WORKFLOW_NOT_COOKIE), and its target is on the lab, as scope matching folds
    it (WORKFLOW_OFF_LAB), since the mode takes http alone and the sign-in would send the password in clear. Raises
    ProfileError, before any password is opened."""
    if session.get("kind") != "cookie" or session_send(session) != "header":
        raise profile.ProfileError(WORKFLOW_NOT_COOKIE)
    try:
        target = records.canonical_target(call["target"])
    except (records.RecordError, TypeError, ValueError):
        raise profile.ProfileError(ACCOUNT_HOST) from None
    if not target.rstrip(".").endswith(scope.LAB_SUFFIX):
        raise profile.ProfileError(WORKFLOW_OFF_LAB)


def variant_skip(call: dict[str, Any]) -> None:
    """A variant call's skip names a step of the call's own list that may be left out: from
    parse.FIRST_SKIP, so never the sign-in or the open after it, to one below the last, which holds the marker. The
    profile holds it to a range alone, and containers/browser-signin/workflow.py checks it again. Raises ProfileError in WORKFLOW_SKIP,
    before any password is opened."""
    inputs = call.get("inputs") if isinstance(call.get("inputs"), dict) else {}
    steps, skip = inputs.get("steps"), inputs.get("skip")
    if not isinstance(steps, list) or type(skip) is not int or not parse.FIRST_SKIP <= skip < len(steps):
        raise profile.ProfileError(WORKFLOW_SKIP)


def access_check(call: dict[str, Any], signed_scope: dict[str, Any], marked: bool = True) -> None:
    """A two-account read is one the signed scope's access_control list names: exactly one item whose
    target, folded as scope matching folds it, is the call's, and whose scheme, port, path (the call's object), marker,
    account and owner_account are the call's own, each compared exactly. Raises ProfileError in ACCESS_UNLISTED
    otherwise, a scope with no list or an empty one included. scope.access_control_problem held each item when the
    scope was signed and verified, so the list's own shape is not judged here; an item that is not a mapping matches
    nothing. A read over http whose target is off the lab (not under scope.LAB_SUFFIX) is refused first, in
    ACCESS_HTTP_OFF_LAB, whatever the list names. A seeded read (`marked` False) brings its own
    canary and names no marker, so its item is matched on the other six: it writes into the
    object, and the list names the objects two accounts may touch at all."""
    inputs = call.get("inputs") if isinstance(call.get("inputs"), dict) else {}
    try:
        target = records.canonical_target(call["target"])
    except (records.RecordError, TypeError, ValueError):
        raise profile.ProfileError(ACCESS_UNLISTED) from None
    if inputs.get("scheme") != "https" and not target.rstrip(".").endswith(scope.LAB_SUFFIX):
        raise profile.ProfileError(ACCESS_HTTP_OFF_LAB)
    wanted = (target, inputs.get("scheme"), inputs.get("port"), inputs.get("object"), inputs.get("marker") if marked else None,
              call.get("account"), call.get("owner_account"))
    listed = signed_scope.get("access_control")
    matches = 0
    for item in listed if isinstance(listed, list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("target"), str):
            continue
        try:
            folded = records.canonical_target(item["target"])
        except (records.RecordError, TypeError, ValueError):
            continue
        held = (folded, item.get("scheme"), item.get("port"), item.get("path"), item.get("marker") if marked else None,
                item.get("account"), item.get("owner_account"))
        if held == wanted and type(item.get("port")) is int and type(inputs.get("port")) is int:
            matches += 1
    if matches != 1:
        raise profile.ProfileError(ACCESS_UNLISTED)


def owner_check(call: dict[str, Any], account: str, step: dict[str, Any], entries: Any, signed_scope: dict[str, Any]) -> None:
    """A two-account read's owner: the call's top-level `owner_account`, an id the signed scope lists in one
    entry for the call's own target, another than `account`, whose sign-in step is the account's own `step`, since the
    tool signs both in by one. Raises ProfileError in NO_OWNER, OWNER_IS_ACCOUNT, OWNER_UNLISTED or OWNER_STEP, which
    quote nothing of the call, or OWNER_NOT_PASSWORD for an entry of another kind; the owner's slots are the account's, so
    nothing of its entry is returned."""
    owner = call.get("owner_account")
    if not isinstance(owner, str) or not owner:
        raise profile.ProfileError(NO_OWNER)
    if owner == account:
        raise profile.ProfileError(OWNER_IS_ACCOUNT)
    found = [e for e in entries if accounts.listed({"accounts": [e]}, owner, call["target"])] if isinstance(entries, list) else []
    if len(found) != 1 or not accounts.listed(signed_scope, owner, call["target"]):
        raise profile.ProfileError(OWNER_UNLISTED)
    if accounts.kind_of(found[0]) != accounts.PASSWORD:
        raise profile.ProfileError(OWNER_NOT_PASSWORD)
    if found[0].get("signin") != step:
        raise profile.ProfileError(OWNER_STEP)


def emulate_slots(call: dict[str, Any], signed_scope: dict[str, Any]) -> dict[str, str]:
    """The emulate slots (profile.EMULATE_SLOTS) of an invoke-atomic call, from the signed scope and the allowlist alone.

    The call's top-level `account` must be listed for the call's target by one accounts entry, which names credential
    kind ssh_key and is one of start_state's identities; the call's target must be the host or an address of one
    emulation_hosts entry, whose ssh_ed25519 fills {emulate.ssh_host}; and the call's atomic_ref input must be one test
    containers/invoke-atomic/allowlist.yaml lists (emulate_screen.allowlist, the plan's reader too), technique and guid together,
    which fills {atomic.technique} and {atomic.guid}. Raises ProfileError in NO_ACCOUNT, ACCOUNT_UNLISTED, EMULATE_KIND,
    EMULATE_NOT_IDENTITY, EMULATE_NO_HOST, EMULATE_IPV6 or EMULATE_TEST_UNLISTED, each quoting nothing of the call."""
    account = call.get("account")
    if not isinstance(account, str) or not account:
        raise profile.ProfileError(NO_ACCOUNT)
    entries = signed_scope.get("accounts")
    found = [e for e in entries if accounts.listed({"accounts": [e]}, account, call["target"])] if isinstance(entries, list) else []
    if len(found) != 1:
        raise profile.ProfileError(ACCOUNT_UNLISTED)
    if accounts.kind_of(found[0]) != accounts.SSH_KEY:
        raise profile.ProfileError(EMULATE_KIND)
    state = signed_scope.get("start_state")
    identities = state.get("identities") if isinstance(state, dict) else None
    if not isinstance(identities, list) or account not in identities:
        raise profile.ProfileError(EMULATE_NOT_IDENTITY)
    host_body = _emulation_host_body(call["target"], signed_scope.get("emulation_hosts"))
    if host_body is None:
        raise profile.ProfileError(EMULATE_NO_HOST)
    # A host the entry names is one naming.canonical_target spells, as _emulation_host_body just did.
    if ":" in naming.canonical_target(call["target"]):
        raise profile.ProfileError(EMULATE_IPV6)
    test = (call.get("inputs") or {}).get("test")
    if not isinstance(test, str) or not profile.ATOMIC_REF.fullmatch(test):
        raise profile.ProfileError(EMULATE_TEST_UNLISTED)
    technique, guid = test.split("/", 1)
    try:
        rows = emulate_screen.allowlist(gate.repo_root())
    except emulate_screen.AllowlistError:
        raise profile.ProfileError(EMULATE_TEST_UNLISTED) from None
    if [(r["technique"], r["guid"]) for r in rows].count((technique, guid)) != 1:
        raise profile.ProfileError(EMULATE_TEST_UNLISTED)
    return {profile.EMULATE_HOST_SLOT: host_body, "atomic.technique": technique, "atomic.guid": guid}


def emulate_refusal(call: dict[str, Any], signed_scope: dict[str, Any]) -> str | None:
    """Why knight run would refuse this invoke-atomic call before it asks the gate (emulate_slots), or None, and None for
    every other call. knight gate check asks it, so it never prints an allow for a call knight run refuses unasked."""
    lane, tool, target = call.get("lane"), call.get("tool"), call.get("target")
    row = next((r for r in accounts.PROFILES if accounts.kind_for(r) == accounts.SSH_KEY and (r.lane, r.tool, r.profile) == (lane, tool, call.get("profile"))), None)
    if row is None or not isinstance(target, str) or not isinstance(call.get("inputs"), dict):
        return None
    try:
        emulate_slots(call, signed_scope)
    except (profile.ProfileError, naming.GraphError) as exc:
        return str(exc)
    return None


def caldera_slots(call: dict[str, Any], signed_scope: dict[str, Any]) -> dict[str, str]:
    """A caldera-import call's account, held to the signed scope before the gate, as emulate_slots holds an
    invoke-atomic call's: the call's top-level `account` must be listed for the
    call's target by one accounts entry, which names credential kind caldera_key, and must be the account of the
    caldera_servers entry the harness named for the call's target and egress port (profile.caldera_server), by an id
    that is text, which the gate holds it to again. The profile takes no account slot, so the result is {}. Raises
    ProfileError in NO_ACCOUNT, ACCOUNT_UNLISTED, CALDERA_KIND or CALDERA_NOT_ITS_SERVER, each quoting nothing of the
    call."""
    account = call.get("account")
    if not isinstance(account, str) or not account:
        raise profile.ProfileError(NO_ACCOUNT)
    entries = signed_scope.get("accounts")
    found = [e for e in entries if accounts.listed({"accounts": [e]}, account, call["target"])] if isinstance(entries, list) else []
    if len(found) != 1:
        raise profile.ProfileError(ACCOUNT_UNLISTED)
    if accounts.kind_of(found[0]) != accounts.CALDERA_KEY:
        raise profile.ProfileError(CALDERA_KIND)
    # The named server is text or the call names none, as mcp_slots holds an MCP call's: an entry whose id is missing,
    # null or the same value of another type is never the one named.
    server = call.get("caldera_server")
    if not isinstance(server, str):
        raise profile.ProfileError(CALDERA_NOT_ITS_SERVER)
    servers = signed_scope.get("caldera_servers")
    named = [e for e in servers if isinstance(e, dict) and e.get("id") == server] if isinstance(servers, list) else []
    if len(named) != 1 or named[0].get("account") != account:
        raise profile.ProfileError(CALDERA_NOT_ITS_SERVER)
    return {}


def cloud_slots(call: dict[str, Any], signed_scope: dict[str, Any]) -> dict[str, str]:
    """A github-org call's one slot, the subject its command line names: the id as the signed scope's row spells it, never
    the caller's. A subject with no one row that names a host, which cloud_target sent to CLOUD_UNLISTED,
    gets that name for its subject too and goes on, so the gate refuses it and the injection pause counts the refusal; no
    token opens for it (accounts.open_cloud). For a listed subject raises ProfileError, before the gate and in a dry run
    too, in CLOUD_ROW_NAMES_ACCOUNT for a call that names an account."""
    row = accounts.cloud_row(signed_scope, call.get("subject"))
    if row is None or call["target"] == CLOUD_UNLISTED:
        return {"subject": CLOUD_UNLISTED}
    if "account" in call:
        raise profile.ProfileError(CLOUD_ROW_NAMES_ACCOUNT)
    return {"subject": row["id"]}


def account_route(prof: profile.Profile, call: dict[str, Any]) -> tuple[bool, str | None]:
    """Whether a call's profile is a row of the account route's table (accounts.PROFILES), and the one kind of
    credential that row opens (accounts.kind_for); (False, None) for any other profile. _execute reads the route here,
    from the row, never from the slots account_slots returns, so a row whose profile takes no slot, as caldera-import's
    import takes none, still opens its key once the gate allows the call, with its watch."""
    row = toolkey.Row(call["lane"], call["tool"], prof.data.get("catalog_profile"))
    return (True, accounts.kind_for(row)) if row in accounts.PROFILES else (False, None)


def _emulation_host_body(target: Any, hosts: Any) -> str | None:
    """The ssh_ed25519 of the one emulation_hosts entry whose host or one of whose addresses is `target`, as
    naming.canonical_target spells each, when it has the schema's shape; None for no such entry, or more than one."""
    try:
        wanted = naming.canonical_target(target) if isinstance(target, str) else None
    except naming.GraphError:
        return None
    found = []
    for entry in hosts if isinstance(hosts, list) and wanted is not None else []:
        if not isinstance(entry, dict):
            continue
        names = [entry.get("host"), *(entry.get("addresses") if isinstance(entry.get("addresses"), list) else [])]
        spelled = set()
        for name in names:
            try:
                spelled.add(naming.canonical_target(name)) if isinstance(name, str) else None
            except naming.GraphError:
                continue
        if wanted in spelled:
            found.append(entry.get("ssh_ed25519"))
    return found[0] if len(found) == 1 and isinstance(found[0], str) and SSH_HOST_BODY.fullmatch(found[0]) else None


def leak_words(hit: str, kind: str | None) -> str:
    """The words a call's output that holds what it was handed is withheld in, by token_in_output's kind of `hit`, and
    the credential `kind` its account route opened: the SSH key's (SSH_KEY_IN_OUTPUT, SSH_KEY_TAIL_IN_OUTPUT) for an
    emulate call, the Caldera key's (CALDERA_KEY_IN_OUTPUT, CALDERA_KEY_TAIL_IN_OUTPUT) for a Caldera import, the cloud
    token's (CLOUD_TOKEN_IN_OUTPUT, CLOUD_TOKEN_TAIL_IN_OUTPUT) for a read of a cloud account, the password's
    (PASSWORD_IN_OUTPUT, PASSWORD_TAIL_IN_OUTPUT) for a sign-in call, and the token's for a token call, whose kind is
    None."""
    if kind == accounts.SSH_KEY:
        return SSH_KEY_IN_OUTPUT if hit == TOKEN_WHOLE else SSH_KEY_TAIL_IN_OUTPUT
    if kind == accounts.CALDERA_KEY:
        return CALDERA_KEY_IN_OUTPUT if hit == TOKEN_WHOLE else CALDERA_KEY_TAIL_IN_OUTPUT
    if kind == accounts.CLOUD_TOKEN:
        return CLOUD_TOKEN_IN_OUTPUT if hit == TOKEN_WHOLE else CLOUD_TOKEN_TAIL_IN_OUTPUT
    if kind is not None:
        return PASSWORD_IN_OUTPUT if hit == TOKEN_WHOLE else PASSWORD_TAIL_IN_OUTPUT
    return KEY_IN_OUTPUT if hit == TOKEN_WHOLE else KEY_TAIL_IN_OUTPUT


def key_route(prof: profile.Profile, call: dict[str, Any], inputs: dict[str, Any]) -> tuple[toolkey.Row | None, str | None]:
    """The route of the key a call's tool takes on its standard input: for the confirm tool, toolkey.CONFIRM and the
    label its obtain input names, whose obtain slot the value is read from; for any other tool,
    token_route's row and server.

    A confirm profile that takes no key on its standard input is refused in NO_CONFIRM_KEY, so no value reaches it by
    any other way and the tool, which reads its value from one frame there alone, sends nothing; one that is not
    toolkey.CONFIRM's row in STDIN_OUTSIDE_TABLE; and a call that names no label in NO_CONFIRM_LABEL. Each refusal comes
    before the gate is asked, a dry run's too."""
    if call["tool"] != profile.CONFIRM_TOOL:
        return token_route(prof, call, inputs)
    if prof.credential_delivery != "stdin":
        raise profile.ProfileError(NO_CONFIRM_KEY)
    if toolkey.Row(call["lane"], call["tool"], prof.data.get("catalog_profile")) != toolkey.CONFIRM:
        raise profile.ProfileError(STDIN_OUTSIDE_TABLE)
    label = prof.obtain_label(inputs)
    if label is None:
        raise profile.ProfileError(NO_CONFIRM_LABEL)
    return toolkey.CONFIRM, label


def confirm_once(entries: list[dict[str, Any]], label: str) -> None:
    """Refuse a confirm call for `label` when the verified chain `entries` hold a confirming call's start for it, as
    toolkey.ToolKeyError in CONFIRM_ONCE: a start is written once the value's slot is spent, so the label was sent to
    its system once already, whatever the call then gave, done, failed, refused by the tool or killed.

    A confirm start whose label cannot be read counts as one for every label, so a chain this cannot read refuses
    rather than lets a second try through. The run loop asks before the gate (key_ready) and once more inside the
    commit, under the chain's lock (key_spend), so two calls racing for one label start at most one."""
    for entry in entries:
        data = entry.get("data")
        if entry.get("kind") != audit.CALL_STARTED or not isinstance(data, dict) or data.get("tool") != profile.CONFIRM_TOOL:
            continue
        named = data.get("confirm")
        if not isinstance(named, dict) or not isinstance(named.get("label"), str) or named["label"] == label:
            raise toolkey.ToolKeyError(CONFIRM_ONCE)


def live_seal(entries: list[dict[str, Any]], slot_name: str) -> dict[str, Any] | None:
    """The live added tool_key entry of the slot `slot_name` in the verified chain `entries`, as toolkey.live_entries
    reads it, or None. An entry whose data is no mapping is passed over first: such an entry adds and removes nothing,
    and the confirm's checks read past it where toolkey.live_keys stops on it."""
    return toolkey.live_entries([e for e in entries if isinstance(e.get("data"), dict)]).get(slot_name)


def dry_of_plan(call: dict[str, Any]) -> dict[str, bool]:
    """The word execute takes for the dry run of a confirm call that a plan holds and that names none yet, as a batch is
    signed from one: {"of_plan": True}; {} for any other tool's call."""
    return {"of_plan": True} if call.get("tool") == profile.CONFIRM_TOOL else {}


def confirm_lines(call: dict[str, Any], argv: list[str], verified_scope: dict[str, Any]) -> list[str]:
    """What the person who signs a confirm call is shown beside its command line, which names its value by a hash alone: which
    find it sends, by the call that made it and the time the audit chain gives, or the one its own plan makes, and the system
    it goes to, with the word that it goes out readable over http. None for every other tool's call. A find the chain cannot
    name is an approval.ApprovalError, which both commands that sign print as a refusal: nobody signs a hash unread."""
    if call.get("tool") != profile.CONFIRM_TOOL:
        return []
    bound, label = argv[argv.index("--seal") + 1], (call.get("inputs") or {}).get(profile.OBTAIN_INPUT)
    _secret, system = scope.obtain_entry(verified_scope.get("obtain"), label)
    if bound == profile.SEAL_OF_PLAN:
        find = "the value a call before it in its own plan finds in the same run"
    else:
        try:
            [entry] = [e for e in audit.entries(call["engagement"]) if e["hash"] == bound]
        except (audit.AuditError, ValueError) as exc:
            raise approval.ApprovalError(f"the audit chain cannot say which value this confirm call sends, so nothing is signed: {exc}") from exc
        find = f"the value call {entry['data'].get('call_id')} found at {entry['time']}, sealed at entry {entry['seq']} of the audit chain"
    over = "over https" if (system or {}).get("scheme") == "https" else "over http, readable on the way"
    return [f"it sends {find}, for the label {json.dumps(label)}, once, to {json.dumps(call.get('target'))} {over}"]


def confirm_seal(prof: profile.Profile, values: dict[str, Any], call: dict[str, Any], planned: bool, dry_run: bool,
                 single: bool = False) -> dict[str, str]:
    """{confirm.seal} (profile.CONFIRM_SEAL_SLOT) for a confirm call, which says on its command line, and so in its
    args_sha256 and its approval, which sealed value it sends; {} for a profile of any other tool.

    For a call of no plan, the hash of the audit chain's entry that sealed the value the label's slot holds now: an approval
    signed for it fits no other, and key_ready and key_spend hold the call to it. A dry run with no such entry is refused
    in CONFIRM_NO_SEAL, since nothing could be signed; a real run is given NO_SEAL, which no seal matches, and key_ready
    refuses it in the words of what is missing. For a `planned` call, the word of-plan: a plan is signed before its value
    is found, and the call is held to its own plan's seal (sealed_by_plan). A real run is planned by its plan reference
    alone, and a dry run also by its caller's word (dry_of_plan), which sends nothing: a batch signed over of-plan covers
    only a call that carries that plan's reference, since any other call's command line names an entry. A planned call on a
    `single` approval is refused (CONFIRM_BY_BATCH): such an approval holds no plan, and of-plan is every plan's word. A
    chain whose lock another writer held raises audit.LockTimeout, Knight's own passing fault."""
    if prof.data.get("tool") != profile.CONFIRM_TOOL:
        return {}
    if planned:
        if single:
            raise profile.ProfileError(CONFIRM_BY_BATCH)
        return {profile.CONFIRM_SEAL_SLOT: profile.SEAL_OF_PLAN}
    try:
        held = live_seal(audit.entries(call["engagement"]), toolkey.obtain_slot(call["engagement"], prof.obtain_label(values)))
    except audit.LockTimeout:
        raise
    except (audit.AuditError, toolkey.ToolKeyError):
        held = None  # key_ready reads the chain once more and says why, in its own words and class
    if held is None and dry_run:
        raise profile.ProfileError(CONFIRM_NO_SEAL)
    return {profile.CONFIRM_SEAL_SLOT: str(held["hash"]) if held is not None else NO_SEAL}


def held_to_seal(entries: list[dict[str, Any]], slot_name: str, bound: str | None, planned: bool) -> None:
    """Refuse, as toolkey.ToolKeyError in CONFIRM_OTHER_SEAL, unless `bound`, what the call's command line says of its seal
    (confirm_seal), is of-plan for a planned call, which sealed_by_plan holds, or for any other the hash of the live added
    entry of the slot `slot_name` in the verified chain `entries`. A call that says nothing (None) is refused."""
    held = live_seal(entries, slot_name)
    wanted = profile.SEAL_OF_PLAN if planned else held.get("hash") if held is not None else None
    if not isinstance(bound, str) or bound != wanted:
        raise toolkey.ToolKeyError(CONFIRM_OTHER_SEAL)


def sealed_by_plan(entries: list[dict[str, Any]], slot_name: str, sha256: Any, entry: Any, key_id: Any = None) -> None:
    """Refuse, as toolkey.ToolKeyError in CONFIRM_NOT_PLANS, unless the live added tool_key entry of the slot `slot_name`
    in the verified chain `entries` carries the plan reference of plan `sha256`'s record at entry `entry`, and, when
    `key_id` is given, adds that key id. The reference is matched by decision.names_record, the test decision.moved
    holds a tool_key entry to, so neither a True for entry 1 nor two missing hashes pass. The live entry is the slot's
    one in toolkey.live_entries, the walk toolkey.live_keys reads the chain by; a slot an unplanned call or another plan's
    call sealed has none that matches."""
    held = live_seal(entries, slot_name)
    live = held["data"] if held is not None else None
    ref = live.get("plan") if live is not None else None
    if not (decision.names_record(ref, entry, sha256) and (key_id is None or (live is not None and live["key_id"] == key_id))):
        raise toolkey.ToolKeyError(CONFIRM_NOT_PLANS)


def sealed_in_run(entries: list[dict[str, Any]], slot_name: str, run_id: Any, rank: Any) -> None:
    """Refuse, as toolkey.ToolKeyError in CONFIRM_OTHER_RUN, unless the value of the slot `slot_name` was sealed in the run
    `run_id` by a call whose rank in the plan is below `rank`, the confirm's own: the live added entry (live_seal) names a
    call id that exactly one start entry before it holds, that start is of the run, and the entry's plan reference gives the
    lower rank. A plan's rank is claimed once, by whichever run comes first (decision.claim_check), so without this a batch
    signed for a second run over the same record could send what the first run found, and a confirm made late what a fresh
    session found. key_ready and key_spend ask it of a planned confirm, beside sealed_by_plan, which holds the plan."""
    held = live_seal(entries, slot_name)
    data = held["data"] if held is not None else {}
    named, ref = data.get("call_id"), data.get("plan")
    starts = [e["data"] for e in entries if held is not None and e.get("kind") == audit.CALL_STARTED and isinstance(e.get("data"), dict)
              and isinstance(named, str) and e["data"].get("call_id") == named and e["seq"] < held["seq"]]
    sealer = ref.get("rank") if isinstance(ref, dict) else None
    if (len(starts) != 1 or not isinstance(run_id, str) or starts[0].get("run_id") != run_id
            or type(sealer) is not int or type(rank) is not int or not sealer < rank):
        raise toolkey.ToolKeyError(CONFIRM_OTHER_RUN)


def sealed_by_done(entries: list[dict[str, Any]], slot_name: str) -> None:
    """Refuse, as toolkey.ToolKeyError in CONFIRM_SEAL_UNDONE, unless the call that sealed the value of the slot
    `slot_name` ended done before the confirm that asks: the live added tool_key entry of the slot (live_seal) names, as
    a str, the call id of exactly one call entry in the verified chain `entries` whose span holds the seal (its start
    entry before the seal and the call entry after it, toolkey.seal_within), and that call entry's status is done.
    `entries` are read before the confirm's commit, so that call entry is before it too.

    So a seal that names no call (no release writes one: toolkey.add_obtained requires the call id), a seal whose call
    has no call entry yet (killed before its record was written, or a confirm that commits between the seal and its
    call's end) or whose call ended failed, halted or abandoned (the loot store refused a secret after the seal, say)
    is never spent, and report._spent_ask finds the done call the seal names. A slot with no live entry passes here,
    for toolkey.obtained_ready and toolkey.spend_obtained to refuse in their words. Every confirm is held to it,
    planned or not; run.key_ready asks it and run.key_spend asks it again under the commit's lock."""
    held = live_seal(entries, slot_name)
    if held is None:
        return
    named, sealed_at = held["data"].get("call_id"), held["seq"]
    if not isinstance(named, str):
        raise toolkey.ToolKeyError(CONFIRM_SEAL_UNDONE)
    ends = [e for e in entries if e.get("kind") == "call" and isinstance(e.get("data"), dict)
            and e["data"].get("call_id") == named and toolkey.seal_within(e["data"].get("start_entry"), sealed_at, e["seq"])]
    if len(ends) != 1 or ends[0]["data"].get("status") != "done":
        raise toolkey.ToolKeyError(CONFIRM_SEAL_UNDONE)


def key_ready(call: dict[str, Any], prof: profile.Profile, verified_scope: dict[str, Any], row: toolkey.Row, server: str,
              now: datetime, *, plan: dict[str, Any] | None = None, bound: str | None = None) -> None:
    """Ask whether the call's key would open, before the gate, opening nothing: for a confirm call, that no start of the
    chain confirmed its label (confirm_once), that its obtain slot holds a live value for the confirm profile
    (toolkey.obtained_ready) and, for a planned call, whose plan reference (decision.plan_ref) is `plan`, that a call
    of the same plan sealed it: the slot's live added entry names the newest record of the plan by its entry and the
    plan by its hash (sealed_by_plan), the record the claim is checked against, in this same run and before the confirm
    (sealed_in_run); and, planned or not, that the call that
    sealed it ended done (sealed_by_done) and that it is the one `bound` names, the call's own command line
    (held_to_seal); for a token call, toolkey.ready. Refusals are toolkey.ToolKeyError, a chain
    that does not verify among them, and a chain lock held past its wait audit.LockTimeout."""
    if row != toolkey.CONFIRM:
        toolkey.ready(call["engagement"], verified_scope, row, server, now)
        return
    try:
        entries = audit.entries(call["engagement"])
    except audit.LockTimeout:
        raise
    except audit.AuditError as exc:
        raise toolkey.ToolKeyError(f"the audit chain of engagement {call['engagement']} does not verify, so no confirm call is run: {exc}") from exc
    confirm_once(entries, server)
    toolkey.obtained_ready(call["engagement"], verified_scope, prof.data.get("id"), server, now)
    if plan is not None:
        record = decision.plan_entry(entries, plan.get("sha256")) if isinstance(plan.get("sha256"), str) else None
        sealed_by_plan(entries, toolkey.obtain_slot(call["engagement"], server), plan.get("sha256"),
                       record["seq"] if record is not None else None)
    sealed_by_done(entries, toolkey.obtain_slot(call["engagement"], server))
    if plan is not None:
        sealed_in_run(entries, toolkey.obtain_slot(call["engagement"], server), call.get("run_id"), plan.get("rank"))
    held_to_seal(entries, toolkey.obtain_slot(call["engagement"], server), bound, plan is not None)


def key_open(call: dict[str, Any], prof: profile.Profile, verified_scope: dict[str, Any], row: toolkey.Row, server: str,
             now: datetime) -> tuple[str, broker.Credential]:
    """The slot name and the opened key of a call the gate allowed: the label's obtain slot and its value for the
    confirm profile alone (toolkey.open_obtained), or the token slot and its token (toolkey.open_for_call). The caller
    zeroes the key once the call ends."""
    if row == toolkey.CONFIRM:
        return (toolkey.obtain_slot(call["engagement"], server),
                toolkey.open_obtained(call["engagement"], verified_scope, prof.data.get("id"), server, now))
    return toolkey.slot(row.tool, server, verified_scope), toolkey.open_for_call(call["engagement"], verified_scope, row, server, now)


def key_spend(call: dict[str, Any], prof: profile.Profile, row: toolkey.Row, server: str, slot_name: str, key_id: str,
              now: datetime, entries: list[dict[str, Any]], data: dict[str, Any], *, plan: dict[str, Any] | None = None,
              bound: str | None = None) -> dict[str, Any]:
    """Spend the call's key inside its commit's check, under the chain's lock, and return the removed entry's data.

    A confirm call is held to confirm_once once more on these `entries`, its value spent by toolkey.spend_obtained, and
    its start entry's `data` given the label it confirms, which confirm_once reads; a token call's token is spent by
    toolkey.spend_at_commit. Refusals are toolkey.ToolKeyError, and nothing is written for them. A planned confirm's
    removed entry carries `plan`, the plan reference its start entry carries, so decision.moved counts the spend as that
    plan record's own work; a token spend and an unplanned confirm keep the removed shape. A planned
    confirm spends only a value a call of its own plan sealed: the slot's live added entry must add `key_id` and name
    `plan`'s record and hash (sealed_by_plan) and come from this run and a lower rank (sealed_in_run), checked here once more on
    these `entries`, under the lock. Every confirm,
    planned or not, spends only a value whose sealing call ended done before this commit (sealed_by_done) and that `bound`
    names (held_to_seal), both checked here once more too, so a find that replaces the value between the signature and
    this lock is never sent under it."""
    if row != toolkey.CONFIRM:
        return toolkey.spend_at_commit(call["engagement"], slot_name, key_id, now, entries)
    confirm_once(entries, server)
    if plan is not None:
        sealed_by_plan(entries, slot_name, plan.get("sha256"), plan.get("entry"), key_id)
    sealed_by_done(entries, slot_name)
    if plan is not None:
        sealed_in_run(entries, slot_name, call.get("run_id"), plan.get("rank"))
    held_to_seal(entries, slot_name, bound, plan is not None)
    spent = toolkey.spend_obtained(call["engagement"], prof.data.get("id"), slot_name, key_id, now, entries)
    data["confirm"] = {"label": server}
    if plan is not None:
        spent["plan"] = dict(plan)
    return spent


def token_watch(token: broker.Credential) -> bytearray:
    """The harness's own copy of a token call's token, which token_in_output searches the tool's output for. The caller
    zeroes it with zero_token."""
    return bytearray(token.key)


def account_watch(password: broker.Credential) -> bytearray:
    """The harness's copy of the password a sign-in call's frame holds after its first `:`, which token_in_output
    searches the tool's output for as it searches for a token; the whole frame (token_watch) when no byte follows a `:`.
    The copy is taken through a memoryview, so no other copy of the password is made. The caller zeroes it with
    zero_token."""
    colon = password.key.find(b":")
    if colon < 0 or colon == len(password.key) - 1:
        return token_watch(password)
    with memoryview(password.key) as view:
        return bytearray(view[colon + 1:])


def open_password(call: dict[str, Any], signed_scope: dict[str, Any], kept: contextlib.ExitStack, extra: dict[str, Any],
                  kind: str = accounts.PASSWORD
                  ) -> tuple[broker.Credential | None, bytearray | None, tuple[list[str], str] | None, bytearray | None]:
    """A sign-in call's sealed password and the harness's watch of it, opened once the gate has allowed the call and its
    argument vector is built, as the token route opens a token; or the refusal's reasons and failure class.

    Both buffers are zeroed when `kept` closes, and the key id of the sealed file goes in `extra` for the chain entry.
    box.run writes the password as the tool's one frame and zeroes it, and token_in_output searches the output for the
    watch. The password is never spent: the commit spends a token alone, so the file stays for the account's next
    call, and checks under the chain's lock that the chain still names its key id live (accounts.gone_at_commit).

    `kind` is the one kind of credential the call's row of the account route opens (accounts.kind_for). For an ssh_key the fourth value is a second watch,
    the key as the tool holds it, decoded from the base64url half the frame carries, since an echo of the key file would show that text and not the stored
    form; for a caldera_key or a cloud_token (WHOLE_KEYS) it is the key folded to lower case, which
    caldera_key_hit searches the output for as a JSON reader would read it back; None for a password. It is zeroed when
    `kept` closes too. A key that does not decode is refused in EMULATE_KEY_UNREAD, so the call never runs with an empty watch. The decode reads the watch
    through a memoryview into one new bytearray (accounts.b64url_into), so it makes no copy of the key that is not
    zeroed. A cloud_token opens through accounts.open_cloud alone, for the account of the one row
    the signed scope holds for the call's subject; every other kind for the call's own `account`."""
    try:
        password = accounts.open_cloud(call, signed_scope) if kind == accounts.CLOUD_TOKEN else accounts.resolve(call["engagement"], call["account"], signed_scope, kind=kind,
                                                                                                                                        more=accounts.tries(call))
    except accounts.AccountError as exc:
        return None, None, ([accounts.unnamed(str(exc), call)], failure.POLICY), None
    except audit.LockTimeout as exc:
        return None, None, ([accounts.unnamed(str(exc), call)], exc.failure_class), None
    kept.callback(password.zero)
    extra["credential_key_id"] = password.key_id
    # A key of WHOLE_KEYS is the key alone, a colon in it one of its bytes, so its watch is the whole key (token_watch),
    # never the part after a colon, which could be one byte that matches any output by chance.
    watch = token_watch(password) if kind in WHOLE_KEYS else account_watch(password)
    kept.callback(zero_token, watch)
    decoded = None
    if kind == accounts.SSH_KEY:
        with memoryview(watch) as view:
            decoded = accounts.b64url_into(view) or bytearray()
        kept.callback(zero_token, decoded)
        if not decoded:
            return None, None, ([EMULATE_KEY_UNREAD], failure.POLICY), None
    elif kind in WHOLE_KEYS:
        decoded = watch.lower()
        kept.callback(zero_token, decoded)
    return password, watch, None, decoded


def open_owner_password(call: dict[str, Any], signed_scope: dict[str, Any], kept: contextlib.ExitStack,
                        extra: dict[str, Any]) -> tuple[broker.Credential | None, bytearray | None, tuple[list[str], str] | None]:
    """A two-account read's owner password and its watch, opened as open_password opens the account's, its
    key id put in `extra` as owner_credential_key_id for the chain entry; (None, None, None) for a call that names no
    owner, which account_slots has already held to a swap profile alone. The tool reads the owner's frame first. Its
    watch is zeroed when `kept` closes, as the account's is, and the call's own zeroing of the account's watch after the
    search leaves this one to `kept`."""
    if "owner_account" not in call:
        return None, None, None
    opened: dict[str, Any] = {}
    password, watch, unopened, _ = open_password(dict(call, account=call["owner_account"]), signed_scope, kept, opened)
    if unopened is None:
        extra["owner_credential_key_id"] = opened["credential_key_id"]
    return password, watch, unopened


def open_passwords(call: dict[str, Any], signed_scope: dict[str, Any], kept: contextlib.ExitStack, extra: dict[str, Any],
                   kind: str = accounts.PASSWORD) -> tuple[broker.Credential | None, bytearray | None, broker.Credential | None,
                                                          bytearray | None, tuple[list[str], str] | None, bytearray | None]:
    """A sign-in call's password and watch (open_password), then a two-account read's owner's (open_owner_password),
    the owner's opened only once the account's was: both of them, and the first refusal or None. Two frames that name
    one user (same_user) are refused in OWNER_SAME_USER once both are open, before any container starts; both buffers
    and both watches are still zeroed when `kept` closes. `kind` is the account's credential kind, which open_password
    opens, and the sixth value its decoded SSH key, None for a password; an owner is always a password (account_slots
    refuses an owner_account on every row but a two-account read's). A swap, a seed, an upgrade or a signed-in workflow
    map opens neither until a done account call has shown each to work (accounts.unshown). A call whose steps hold the
    account's own password (step_holds_password) is refused once it is open, in WORKFLOW_STEP_PASSWORD."""
    try:
        unshown = accounts.unshown(call, signed_scope)
    except audit.LockTimeout as exc:
        return None, None, None, None, ([accounts.unnamed(str(exc), call)], exc.failure_class), None
    if unshown is not None:
        return None, None, None, None, ([unshown], failure.POLICY), None
    password, watch, unopened, decoded = open_password(call, signed_scope, kept, extra, kind)
    if unopened is not None:
        return password, watch, None, None, unopened, decoded
    if password is not None and step_holds_password(call, password):
        return password, watch, None, None, ([WORKFLOW_STEP_PASSWORD], failure.POLICY), decoded
    owner_password, owner_watch, unopened = open_owner_password(call, signed_scope, kept, extra)
    if unopened is None and password is not None and owner_password is not None and same_user(password, owner_password):
        unopened = ([OWNER_SAME_USER], failure.POLICY)
    return password, watch, owner_password, owner_watch, unopened, decoded


def step_holds_password(call: dict[str, Any], password: broker.Credential) -> bool:
    """Whether a step of the call's own step list, in its path, name or value, or the call's marker holds the
    account's password, the bytes after the first `:` of its frame, as written or percent-decoded. The one copy made of it is zeroed."""
    inputs = call.get("inputs")
    steps = inputs.get("steps") if isinstance(inputs, dict) else None
    if not isinstance(steps, list):
        return False
    secret = password.key[password.key.find(b":") + 1:]
    try:
        texts = [str(step[key]) for step in steps if isinstance(step, dict) for key in ("path", "name", "value") if key in step]
        texts.append(str(inputs.get("marker", "")))
        return bool(secret) and any(secret in form.encode("utf-8", "surrogatepass") for text in texts for form in (text, unquote(text)))
    finally:
        zero_token(secret)


def same_user(one: broker.Credential, other: broker.Credential) -> bool:
    """Whether two sealed frames, each `<user name>:<password>`, name one user: the bytes before the first `:` of each,
    compared in place through memoryviews, so no byte of either is copied. A frame with no `:` holds no user name and
    matches nothing."""
    ends = one.key.find(b":"), other.key.find(b":")
    if min(ends) < 0 or ends[0] != ends[1]:
        return False
    with memoryview(one.key) as a, memoryview(other.key) as b:
        return a[:ends[0]] == b[:ends[1]]


# How an encoder writes the bytes it does not write as they are: JSON (and with / escaped, or with the three HTML signs as
# Go writes them), a quoted literal, HTML in its two spellings of the quotes, a percent-encoded path and a form value.
_BACK = bytes((0x5C,))
_JSON = {0x22: _BACK + b'"', 0x5C: _BACK * 2}
_HTML = {0x26: b"&amp;", 0x3C: b"&lt;", 0x3E: b"&gt;"}
_PERCENT = {byte: b"%%%02X" % byte for byte in range(0x20, 0x7F) if not (chr(byte).isalnum() or chr(byte) in "-._~")}
ESCAPES: tuple[dict[int, bytes], ...] = (
    _JSON, _JSON | {0x2F: _BACK + b"/"}, _JSON | {0x26: _BACK + b"u0026", 0x3C: _BACK + b"u003c", 0x3E: _BACK + b"u003e"},
    {0x27: _BACK + b"'", 0x5C: _BACK * 2}, _HTML | {0x22: b"&quot;", 0x27: b"&#x27;"}, _HTML | {0x22: b"&#34;", 0x27: b"&#39;"},
    _PERCENT, _PERCENT | {0x20: b"+"},
)


def passwords_in_output(watches: Sequence[bytearray | None], proc: subprocess.CompletedProcess[bytes], cut: tuple[bool, bool]) -> str | None:
    """token_in_output for each watch a call holds, the account's and a two-account read's owner's: a whole
    password found in either outranks a tail found in either, and None when neither is found. Each is searched for as it is
    and in every form of ESCAPES that changes it, since a test account's password may hold what an encoder rewrites; each
    form is zeroed once searched."""
    hits: list[str | None] = []
    for watch in watches:
        if watch is None:
            continue
        hits.append(token_in_output(watch, proc, cut=cut))
        for table in ESCAPES:
            if not any(byte in table for byte in watch):
                continue
            form = bytearray()
            for byte in watch:
                form += table.get(byte) or byte.to_bytes(1, "big")
            hits.append(token_in_output(form, proc, cut=cut))
            zero_token(form)
    return TOKEN_WHOLE if TOKEN_WHOLE in hits else next((hit for hit in hits if hit is not None), None)


def watched_hit(watch: bytearray, owner_watch: bytearray | None, decoded: bytearray | None,
                proc: subprocess.CompletedProcess[bytes] | None, output_cap: int, stopping: bool, mem_cut: bool,
                kind: str | None = accounts.SSH_KEY) -> str | None:
    """The hit a call's output holds once the tool has returned, for each watch the call holds: TOKEN_WHOLE, TOKEN_TAIL
    or None, and None when no container ran. The token's or the account's watch and a two-account read's owner's are
    searched as passwords_in_output searches them, over the streams token_cut names cut; an emulate call's SSH key is
    then searched in the form the tool holds it, `decoded` (ssh_key_hit), and a Caldera import's key or a
    cloud token, of a `kind` in WHOLE_KEYS, as JSON may spell it (caldera_key_hit), unless a whole hit was found, and a
    whole hit there wins a tail found before. Whatever the
    search raises, the call's own watch and the decoded key are zeroed before this returns; the owner's watch is left
    to `kept`, as before. _execute's watch block, kept here so _execute stays within its recorded length."""
    try:
        cut = token_cut(proc, output_cap, stopping, mem_cut) if proc is not None else (False, False)
        hit = passwords_in_output((watch, owner_watch), proc, cut) if proc is not None else None
        # A forged token that works holds the real token's payload segment, so it is watched too.
        if hit != TOKEN_WHOLE and proc is not None:
            hit = payload_hit(watch, proc, cut) or hit
        # An SSH key is watched in the form the tool holds it too, and a whole hit wins a tail.
        if hit != TOKEN_WHOLE and decoded is not None and proc is not None:
            hit = (caldera_key_hit if kind in WHOLE_KEYS else ssh_key_hit)(decoded, proc, cut) or hit
    finally:
        zero_token(watch)
        if decoded is not None:
            zero_token(decoded)
    return hit


# The shortest payload segment of a token watched on its own: a shorter one is too likely to be chance.
PAYLOAD_MIN = 16


def payload_hit(watch: bytearray, proc: subprocess.CompletedProcess[bytes], cut: tuple[bool, bool]) -> str | None:
    """Whether the tool's output holds the payload segment of a JSON Web Token `watch`, the bytes between its first and its
    second dot, at least PAYLOAD_MIN long, as token_in_output tells: a null_sig or alg_none token the application takes
    keeps the real token's payload, so a tool that printed one would leave a working credential.
    None for a watch that is no such token. The copy it searches is zeroed before this returns."""
    first = watch.find(b".")
    second = watch.find(b".", first + 1) if first >= 0 else -1
    if second - first - 1 < PAYLOAD_MIN:
        return None
    payload = watch[first + 1:second]  # one copy, a bytearray already, zeroed below
    try:
        return token_in_output(payload, proc, cut=cut)
    finally:
        zero_token(payload)


def passwords_gone(call: dict[str, Any], signed_scope: dict[str, Any], extra: dict[str, Any], entries: Sequence[dict[str, Any]]) -> str | None:
    """accounts.gone_at_commit for the account's password, then for a two-account read's owner's, under the
    commit's lock: the first refusal, or None when the chain still names both key ids live. A cloud call's account is its
    cloud_account, which cloud_target set from the signed row."""
    account = call["cloud_account"] if call.get("lane") == "cloud-audit" else call["account"]
    gone = accounts.gone_at_commit(call["engagement"], account, signed_scope, extra["credential_key_id"], entries, accounts.tries(call))
    if gone is None and "owner_credential_key_id" in extra:
        gone = accounts.gone_at_commit(call["engagement"], call["owner_account"], signed_scope, extra["owner_credential_key_id"], entries)
    # And the password shown to work is the one this commit sends: a key replaced since it was opened starts unshown.
    return accounts.unnamed(gone, call) if gone is not None else accounts.unshown(call, signed_scope, list(entries))


def noted_sign_ins(extra: dict[str, Any], records: Sequence[dict[str, Any]]) -> Sequence[dict[str, Any]]:
    """`records` as they are, with how each password of the call fared put in `extra` for the chain's closing entry
    (accounts.outcomes, or accounts.flow_outcomes for a signed-in workflow map's records, which name their `kind`), whether
    the call ends done or failed. A call whose line Knight never read says nothing there, and its start is counted as a try."""
    if records and "credential_key_id" in extra:
        extra["sign_ins"] = (accounts.flow_outcomes(extra["credential_key_id"]) if "kind" in records[0]
                             else accounts.outcomes(records[0], extra["credential_key_id"], extra.get("owner_credential_key_id")))
    return records


def passwords_unsent(extra: dict[str, Any]) -> dict[str, Any]:
    """What a started sign-in call's closing entry says of its passwords when it is proven that its tool never started: a
    `sign_ins` that names none, so accounts._fared counts nothing for it. Nothing for any other call.
    Asked only where the proof stands, never of a call whose tool or guard may still run: any doubt counts as a try."""
    return {"sign_ins": {}} if "credential_key_id" in extra and type(extra.get("start_entry")) is int else {}


def tool_not_started(extra: dict[str, Any], unstopped: bool) -> None:
    """What the entries say of a call whose tool provably never started, on each road that proves it: a stop before the tool
    (container.Outcome.stopped; a closed window sets it too), a relay or proxy that was not ready, and a container Docker's
    own record says never ran. A committed change was not sent, and neither was a password; but where a container
    of the call may still stand (`unstopped`), the call is marked so and its passwords count as tries."""
    if "change_outcome" in extra:
        extra["change_outcome"]["started"] = False
    extra.update({"unstopped": True} if unstopped else passwords_unsent(extra))


# The exit of a browser that refused what it had made (containers/browser-signin/browse.py REFUSED, held equal by a test). Of the
# refusals only target_unreached prints its record.
FLOW_REFUSED = 4


RELAY_OVER = ("no page was read, and the call's relay cut or held back what it asked for at Knight's own cap on how many bytes a reply or a call may "
              "bring back; this does not say that the target was not reached")


def over_the_cap(code: int, output: bytes, report: relaycall.Report | None, said: tuple[str, str]) -> tuple[str, str]:
    """`said`, a non-zero exit's reason and failure word (_exit_reason), or Knight's own for a browser that reached no page
    (target_unreached, the one refusal of FLOW_REFUSED that prints its record) beside a relay that cut a reply, or sent a
    request not at all, at the cap on bytes: the relay answers those itself, so the browser takes the target for one that
    never answered."""
    held = report is not None and not report.garbled and any(relaycall.over(report.refused))
    return (RELAY_OVER, "relay_over_max") if held and code == FLOW_REFUSED and output and said[1] == "tool_exit" else said


def exit_sign_ins(prof: profile.Profile, extra: dict[str, Any], code: int, started: bool | None, output: bytes) -> None:
    """How a sign-in call's passwords fared, where its tool's exit still proves it; else nothing is said, and
    each sign-in its start names counts as a try.

    A docker run exit whose container's State says it never ran sent no password; a State Knight could not read proves
    nothing. A signed-in map or variant that reached no page prints its record all the same (target_unreached), and the
    browser prints one only after each of its sign-ins passed the check path, so a record its parser takes says each signed in, as
    after a clean exit. Nothing else of that record is used."""
    if code in DOCKER_EXITS and started is False:
        tool_not_started(extra, extra.get("unstopped") is True)
    elif code == FLOW_REFUSED and profile.workflow_mode(prof):
        with contextlib.suppress(parse.ParseError, parsers.FieldError, sandbox.SandboxViolation, sandbox.SandboxError):
            noted_sign_ins(extra, sandbox.parse(parsers.get(prof.data["parser"]), output))


# A list call's output that does not answer the objects the call names, one for one.
OBJECTS_UNANSWERED = "the sign-in tool's output does not hold one answer for each object this call names, in their order; nothing from it is used"


def objects_refused(call: dict[str, Any], records: Sequence[dict[str, Any]]) -> str | None:
    """Why a finished list call's `records` are not used, or None: one for each object the call names, in the call's order, since
    a record says which object it is of by its place alone. None for any other call."""
    if toolkey.Row(call["lane"], call["tool"], call.get("profile")) != accounts.LIST_ROW:
        return None
    wanted = len(accountsource.single_reads(call.get("inputs")))
    return None if wanted and [r.get("object") for r in records] == list(range(1, wanted + 1)) else OBJECTS_UNANSWERED


# The JSON escapes a reader turns into one byte by the letter after the backslash (json_folded): the solidus, the
# quotation mark and the backslash into themselves, the five control letters into their controls.
_JSON_ESCAPES = {ord("/"): ord("/"), ord('"'): ord('"'), ord("\\"): ord("\\"), ord("b"): 8, ord("f"): 12, ord("n"): 10,
                 ord("r"): 13, ord("t"): 9}
_HEX = {c: int(chr(c), 16) for c in b"0123456789abcdefABCDEF"}


def _hex4(digits: memoryview) -> int:
    """The number the four bytes `digits` spell as hexadecimal digits, or -1 when one is no such digit; json_folded
    hands it four bytes alone."""
    value = 0
    for c in digits:
        if (digit := _HEX.get(c)) is None:
            return -1
        value = value << 4 | digit
    return value


def json_folded(stream: bytes | bytearray) -> bytearray:
    """`stream` as a JSON reader reads the text of its strings back, folded to lower case, in a new bytearray the caller
    zeroes (caldera_key_hit): each escape turned into its byte, a \\u escape into the byte it names when that is ASCII
    and into a zero byte, which no key holds, when it names any other or holds a byte that is no hex digit, and every
    ASCII capital folded. An escape the stream's end cuts reads as nothing, so a cut stream's reading ends on its last
    whole byte, where token_in_output looks for a tail. Bytes outside an escape are kept, so the result holds the text
    of every string parse.caldera_import_v1 reads, folded as it folds a step's host and ability id. `stream` is read
    through memoryview slices, and the work buffer is zeroed before this returns; a buffer it outgrew is freed unzeroed
    and may hold decoded text, which `stream`, never zeroed either, holds as escapes."""
    out = bytearray()
    with memoryview(stream) as view:
        at = 0
        # A pass reads one escape, two bytes at the least, or ends the loop, so len(stream) passes always reach the end,
        # and no slip in an advance below can spin the search on and fill the memory.
        for _ in range(len(stream)):
            if (slash := stream.find(b"\\", at)) < 0:
                break
            out += view[at:slash]
            letter = stream[slash + 1] if slash + 1 < len(stream) else -1
            if letter < 0 or (letter == ord("u") and slash + 6 > len(stream)):
                at = len(stream)
                break
            if letter == ord("u"):
                value = _hex4(view[slash + 2:slash + 6])
                out.append(value if 0 <= value < 0x80 else 0)
                at = slash + 6 if value >= 0 else slash + 2
            else:
                out.append(_JSON_ESCAPES.get(letter, 0))
                at = slash + 2
        out += view[at:]
    folded = out.lower()
    zero_token(out)
    return folded


def case_folded(stream: bytes | bytearray) -> bytearray:
    """`stream` with every ASCII capital folded and nothing else changed, in a new bytearray the caller zeroes
    (caldera_key_hit): the reading that finds a key sent back in another case where a backslash before it would take
    its first byte as an escape's letter in json_folded's. The one copy made
    on the way is zeroed."""
    copy = bytearray(stream)
    folded = copy.lower()
    zero_token(copy)
    return folded


def caldera_key_hit(folded: bytearray, proc: subprocess.CompletedProcess[bytes], cut: tuple[bool, bool]) -> str | None:
    """Whether the tool's output holds a Caldera key as a JSON reader would read it back or in another case, as
    token_in_output tells: TOKEN_WHOLE when either stream, read with its escapes turned into bytes and its capitals
    folded (json_folded) or with its capitals folded alone (case_folded), holds the key `folded` to lower case;
    TOKEN_TAIL when a cut stream so read ends in its first bytes and neither reading holds it whole; else None. The raw
    watch misses a key the server sent back escaped or in another case, which the
    parser would read back and fold into a step's host or ability id; found here, it is withheld as the raw key is,
    before either stream is stored or parsed. Every reading made is zeroed before this returns, though a later one
    raised."""
    readings: list[bytearray] = []
    try:
        for read in (json_folded, case_folded):
            for stream in (proc.stdout or b"", proc.stderr or b""):
                readings.append(read(stream))
        hits = {token_in_output(folded, subprocess.CompletedProcess(proc.args, proc.returncode, readings[at], readings[at + 1]), cut=cut)
                for at in (0, 2)}
        return TOKEN_WHOLE if TOKEN_WHOLE in hits else TOKEN_TAIL if TOKEN_TAIL in hits else None
    finally:
        for reading in readings:
            zero_token(reading)


def ssh_key_hit(decoded: bytearray, proc: subprocess.CompletedProcess[bytes], cut: tuple[bool, bool]) -> str | None:
    """Whether the tool's output holds an SSH key, as token_in_output tells: TOKEN_WHOLE for the whole key file
    `decoded`, or one line of its base64 body after the first, whose bytes are the same for every unencrypted Ed25519
    key, at least KEY_LINE_MIN long, found whole in either stream, with a carriage return or none, however the tool
    ended its lines; TOKEN_TAIL for a cut stream ending in the file's first bytes, its lines ended as the file ends them
    or by a line feed or both; else None. It reads `decoded` through
    memoryview slices, and the copy it makes for the tail is zeroed before this returns (_respelled_hit)."""
    hit = token_in_output(decoded, proc, cut=cut)
    if hit == TOKEN_WHOLE:
        return hit
    streams = (proc.stdout or b"", proc.stderr or b"")
    with memoryview(decoded) as key:
        lines = []
        start = 0
        while (end := decoded.find(b"\n", start)) >= 0:
            lines.append((start, end))
            start = end + 1
        lines.append((start, len(decoded)))
        # A key stored with carriage return and line feed line ends, or with spaces or tabs after a line, holds them in
        # the span: they are no part of the line, which a tool may print without them.
        lines = [(a, a + _trimmed(decoded, a, b)) for a, b in lines]
        body = [(a, b) for a, b in lines if not decoded.startswith(b"-----", a)][1:]
        for a, b in body:
            if b - a < KEY_LINE_MIN:
                continue
            with key[a:b] as line:
                if any(line in stream for stream in streams):
                    return TOKEN_WHOLE
        # A stream cut inside the key ends in its first bytes as the tool wrote its line ends, which may not be the
        # stored key's, so the tail is asked of the trimmed lines under each of the two.
        for line_end in (b"\n", b"\r\n"):
            hit = _respelled_hit(key, lines, line_end, proc, cut) or hit
            if hit == TOKEN_WHOLE:
                return hit
    return hit


def _trimmed(decoded: bytearray, a: int, b: int) -> int:
    """The length of the line decoded[a:b] without the spaces, tabs and carriage returns at its end."""
    while b > a and decoded[b - 1] in b" \t\r":
        b -= 1
    return b - a


def _respelled_hit(key: memoryview, lines: list[tuple[int, int]], end: bytes, proc: subprocess.CompletedProcess[bytes],
                   cut: tuple[bool, bool]) -> str | None:
    """token_in_output for the key's `lines` joined by `end`. The one copy is made at its full size and written through
    a memoryview, so none of it is moved or left behind, and it is zeroed whatever the search raises."""
    form = bytearray(sum(b - a for a, b in lines) + len(end) * (len(lines) - 1))
    try:
        with memoryview(form) as into:
            at = 0
            for n, (a, b) in enumerate(lines):
                if n:
                    into[at:at + len(end)] = end
                    at += len(end)
                into[at:at + b - a] = key[a:b]
                at += b - a
        return token_in_output(form, proc, cut=cut)
    finally:
        zero_token(form)


def signin_failure(records: Sequence[dict[str, Any]], field: str = "signins") -> tuple[str, str, str] | None:
    """The fixed sentence, failure word and class (SIGNIN_FAILURES, UPGRADE_FAILURES, or WALK_FAILURES for the field
    sign_in_walks) a sign-in call or a sign-in walk fails in when its record carries an error word, or None for a record
    with none. The call fails once and files no record; nothing retries it. Each parser gives an error only from its own
    word list, so the fault entry it falls back on is never reached."""
    word = next((r.get("error") for r in records if r.get("error") is not None), None)
    if word is None:
        return None
    if field == "sign_in_walks":
        return WALK_FAILURES.get(word, WALK_FAILURES["fault"])
    return (SIGNIN_FAILURES | UPGRADE_FAILURES).get(word, SIGNIN_FAILURES["fault"])


def signin_failed(result: Result, extra: dict[str, Any], records: Sequence[dict[str, Any]], failed: tuple[str, str, str]) -> None:
    """Fail the call on a sign-in, swap or seed line that ended in an error word (signin_failure): the line's records are
    filed nowhere. A seeded read's committed change settles its outcome on them first (changelog.outcome), so a write
    answered before a later read failed is named with its status in the change log, not left unknown;
    a settled outcome is kept when the record is written."""
    result.status, result.reasons, extra["failure"], result.failure_class = "failed", [failed[0]], "harness" if failed[2] == failure.INFRA_FATAL else "tool_exit", failed[2]
    if "change_outcome" in extra:
        extra["change_outcome"] = changelog.outcome(extra["change_outcome"], result.responses, list(records))


def jwt_stopped(result: Result, reason: str, prof: profile.Profile, proc: subprocess.CompletedProcess[bytes] | None,
                values: dict[str, Any], extra: dict[str, Any]) -> list[str]:
    """The reasons of a call whose tool exited non-zero: `reason` alone, or, for Knight's jwt_tool wrapper that stopped as
    it says it does, exit 1 with one word of JWT_STOPS on standard error, `reason` with that word's sentence.
    The lines it printed first stand, so the ones that parse as the call's own are filed as `result`'s
    jwt_checks and counted: a forged token the application took is not lost because a later connection broke. The call
    stays failed, and nothing the image wrote is quoted. The call reached no token scan's hit, which ends it earlier, and
    a memory-killed call never comes here: nothing it wrote is parsed. The offline mode prints its one line last, so a stopped
    offline call says its word alone and nothing it printed is parsed. `extra`, the run record's, names the parser and the
    sandbox it ran in, as a done call's does. A fault of Knight's own sandbox is said as Knight's, never the output's."""
    word = proc.stderr.decode("ascii", "replace") if proc is not None else ""
    if (proc is None or prof.data.get("parser") not in ("jwt_tool_v1", "jwt_offline_v1") or proc.returncode != 1 or word[-1:] != "\n"
            or word[:-1] not in JWT_STOPS):
        return [reason]
    said = f"{reason}: {JWT_STOPS[word[:-1]]}"
    if prof.data.get("parser") == "jwt_offline_v1":
        return [said]
    entry = parsers.get("jwt_tool_v1")
    extra["parser"], extra["parser_sandbox"] = entry.name, sandbox.backend()
    try:
        records = sandbox.parse(entry, proc.stdout)
        parse.jwt_check(records, values.get("attack"), whole=False, rounds=jwt_rounds(values))
        # A stop never follows the last line, and a word of JWT_UNSENT follows none: lines that say otherwise are no record.
        if records and (word[:-1] in JWT_UNSENT or len(records) >= parse.JWT_SENDS[values["attack"]] * jwt_rounds(values)):
            raise parse.ParseError("more lines than a run that stopped so can print")
    except (sandbox.SandboxError, parsers.FieldError):
        return [f"{said}; Knight could not parse what it printed before it stopped, so it is kept as evidence alone"]
    except (parse.ParseError, sandbox.SandboxViolation):
        return [f"{said}; what it printed before it stopped is not in its form, so none of it is kept as a record"]
    if not records:
        return [f"{said}; no forged token was answered"]
    result.jwt_checks = [{"target": result.call["target"], **r} for r in records]
    taken = f"; {JWT_TAKEN_STOPPED}" if any(r.get("matches_baseline") is True for r in records) else ""
    return [f"{said}; {len(records)} of the {parse.JWT_SENDS[values['attack']] * jwt_rounds(values)} forged tokens were answered before it stopped, and those lines stand{taken}"]


def jwt_rounds(values: dict[str, Any]) -> int:
    """How many rounds a jwt_tool live call's `rounds` input asks: 1 or 3, or 0 for anything else, which parse.jwt_check
    refuses."""
    rounds = values.get("rounds", "1")
    return int(rounds) if rounds in ("1", "3") else 0


def directory_lines(records: list[dict[str, Any]]) -> list[str]:
    """The lines beneath a done directory-paths call: its paths by id, the first DIRECTORY_SHOWN of them, and then always
    what they do not say: none was tried, which relations of the data were not read, by name, and who was left out."""
    *paths, end = records
    lines = [f"{len(paths)} {'path' if len(paths) == 1 else 'paths'} to a computer as its administrator, worked out from the collected data and none tried"
             + ("; one through a group that holds every account of a kind is a finding, see knight findings" if any(identity.directory_group(p["nodes"]) for p in paths) else "")
             + "".join(f"; {DIRECTORY_CUT_WORDS[word]}" for word in end["cut"])]
    for path in paths[:DIRECTORY_SHOWN]:
        steps = "".join(f" {edge} {node}" for edge, node in zip(path["edges"], path["nodes"][1:], strict=True))
        lines.append(f"  {path['nodes'][0]}{steps}")
    if len(paths) > DIRECTORY_SHOWN:
        lines.append(f"  and {len(paths) - DIRECTORY_SHOWN} more in the run record")
    unread = f"not read, though the data holds it: {', '.join(end['not_read'])}" if end["not_read"] else "the data holds nothing Knight has a name for and did not read"
    lines.append(f"{unread}. Only group membership and local administrators were followed, so an account with no path here is not shown to be safe")
    for head, words in (("left out", DIRECTORY_COUNT_WORDS), ("taken in", DIRECTORY_TAKEN_WORDS)):
        counted = [f"{end[key]} {said}" for key, said in words.items() if end[key]]
        if counted:
            lines.append(f"{head}: {'; '.join(counted)}")
    return lines


def key_lines(result: Any) -> list[str]:
    """The one fixed line beneath a done jwt_tool offline call (JWT_KEY_LINES), and a done directory-paths call's paths with what it did
    not read (directory_lines); none for any other call, an osint lookup's among them."""
    if walked := getattr(result, "directory_paths", None):
        return directory_lines(walked)
    keys = getattr(result, "jwt_keys", None)
    return [JWT_KEY_LINES[keys[0]["found"]]] if keys else []


def jwt_filed(named: list[dict[str, Any]], extra: dict[str, Any], values: dict[str, Any], call: dict[str, Any], egress_port: int | None,
              slots: dict[str, Any]) -> list[dict[str, Any]]:
    """`named`, a done jwt_tool live call's records, with the run record's origin set: the
    scheme and port the call asked, which token_check_slots held to the signed entry's, the check's id, and the SHA-256 of
    that entry whole, rebuilt from the slots it filled (verify/identity.py check_sha256). A jwt record names no port and no
    check, so an identity finding is placed and its check named by this (findings.candidate_identity), never by the path or
    the canary themselves."""
    entry = {"id": values.get("check"), "target": call.get("target"), "scheme": values.get("scheme"), "port": egress_port,
             "path": slots.get("identity.path"), "canary": slots.get("identity.canary")}
    extra["origin"] = {"scheme": values.get("scheme"), "port": egress_port, "check": values.get("check"), "check_sha256": identity.check_sha256(entry)}
    return named


def token_cut(proc: subprocess.CompletedProcess[bytes], output_cap: int, stopping: bool, mem_cut: bool) -> tuple[bool, bool]:
    """Whether the tool's standard output and its standard error, in that order, may have been cut while it wrote.

    The capture reads stdout to `output_cap` and one byte more, so stdout is cut when it is longer than `output_cap`
    and one of exactly that length was written whole; it reads stderr to container.MAX_STDERR and no further, so stderr
    is cut when it reached that cap. Both are cut when the tool was killed: by a halt, a lane stop or the run's own stop
    (`stopping`), when `mem_cut` says the memory verdict is not clean, or at any non-zero exit. docker run gives a signal
    death as 128 plus the signal (137 is 128+SIGKILL, 139 128+SIGSEGV, 159 128+a seccomp SIGSYS) and its own failures as
    125 to 127; subprocess gives a signal as a negative code. Knight cannot tell a deliberate non-zero exit from a crash
    that cut the stream mid-token, so it fails closed: any non-zero exit counts as a cut, as a memory
    kill does at any exit, 0 and 1 included, since the tool's exit is not the kill's signal and an unknown
    verdict cannot rule a kill out. A cut stream ending in the token's first bytes may be the token cut there, so it is a
    tail and nothing the tool wrote is kept. A stream Knight saw no cut in (a clean exit 0, a clean verdict, no stop, under
    its cap) is stored and treated as written whole; a tool that exits 0 without flushing a buffered write that held the
    token is the residual Knight cannot see (known-gaps.md), which no token tool it ships can reach."""
    killed = stopping or proc.returncode != 0 or mem_cut
    return killed or len(proc.stdout or b"") > output_cap, killed or len(proc.stderr or b"") >= container.MAX_STDERR


def token_in_output(watch: bytearray, proc: subprocess.CompletedProcess[bytes] | subprocess.CompletedProcess[bytearray],
                    cut: tuple[bool, bool] = (False, False)) -> str | None:
    """Which hit the tool's output holds: TOKEN_WHOLE when its standard output or standard error holds the token's raw
    bytes, TOKEN_TAIL when a stream `cut` names (stdout first, then stderr; token_cut) ends with its first bytes and
    neither holds it whole, and None for no hit.

    A stream token_cut names cut (its cap, a stop, a non-clean memory verdict or any non-zero exit) can end inside the
    token, so its last bytes being the token's first one or more is a hit, though not a whole token: the bytes may be the token's start or chance, as a single shared byte is (about
    one cut stream in 94 ends on the first byte of a token of printable ASCII). A stream the tool wrote whole ending so is
    chance, and only the whole token is a hit there. The search reads `watch` in place through memoryview slices, so it
    makes no copy of the token; an empty watch holds no token and is found nowhere."""
    if not watch:
        return None
    if any(watch in stream for stream in (proc.stdout or b"", proc.stderr or b"")):
        return TOKEN_WHOLE
    with memoryview(watch) as token:
        for stream, ended_inside in ((proc.stdout or b"", cut[0]), (proc.stderr or b"", cut[1])):
            if not ended_inside:
                continue
            with memoryview(stream) as tail:
                for k in range(1, min(len(token), len(tail) + 1)):
                    if tail[len(tail) - k:] == token[:k]:
                        return TOKEN_TAIL
    return None


def zero_token(buffer: bytearray) -> None:
    """Overwrite every byte of a token copy with zero."""
    buffer[:] = bytes(len(buffer))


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
    # The name an https client checks the server's certificate against: the entry's target as the gate holds it.
    try:
        name = records.canonical_target(target)
    except records.RecordError:
        return {}
    return {"mcp.path": path, "mcp.scheme": scheme, "mcp.server_name": name}


def pipe_requests(prof: profile.Profile, values: dict[str, Any]) -> int:
    """The most request frames a call of `prof` may write on its model pipe for the call's checked input `values`, the
    cap the profile states (profile.Profile.pipe_requests): weights in the file, under its exec_sha256 row,
    times inputs the approval's signed argument hash binds, or for a pipe of the second form one such input's value, one
    frame a request. The run loop hands it to modelpipe.Pipe."""
    return prof.pipe_requests(values)


def pipe_temperature(prof: profile.Profile, values: dict[str, Any]) -> int:
    """The temperature, in tenths, a call of `prof` asks its model at for the call's checked input `values`:
    the input its model_pipe table names, which the approval's signed argument hash binds, or 0. The run loop hands
    it to modelpipe.Pipe, which alone sends it; the tool's requests cannot carry one."""
    return prof.pipe_temperature(values)


def model_pipe_for(call: dict[str, Any], call_id: str, prof: profile.Profile, values: dict[str, Any], verified_scope: dict[str, Any],
                   pipe_config: dict[str, Any] | None, output_cap: int, hard: datetime, note: NoteTake | None,
                   kept: contextlib.ExitStack, extra: dict[str, Any], public_key: Path | None) -> modelpipe.Pipe | None:
    """A model pipe call's pipe, made where _execute made it (moved here as it stood, so _execute keeps its recorded
    length), or None for a call with no pipe."""
    if pipe_config is None or prof.model_pipe is None:
        return None
    limits = verified_scope.get("limits") if isinstance(verified_scope.get("limits"), dict) else {}
    # Held to the call's hard deadline, the one box.run holds the tool to, on the clock box.run reads; a notebook call takes its slot's note once its tool starts (note_take), and what it took is read once box.run returns (taken).
    model_pipe = modelpipe.Pipe(call["engagement"], call_id, pipe_config, limits, pipe_requests(prof, values), output_cap, hard, clock=lambda: credential._now(),
                                temperature=pipe_temperature(prof, values), take=note,
                                halted=lambda entries: audit.halt_stands(call["engagement"], entries, public_key, verified_scope))
    kept.callback(model_pipe.close)
    # Each request body is decoded as it arrives (modelpipe.decoded), so every record of the call from here says where, as
    # parser_sandbox, whichever arm ends it: a deadline or a run error, a refusal, the decode's own refusal, the tool's exit or the parse.
    extra["parser_sandbox"] = sandbox.backend()
    return model_pipe


def suggest_prompt(prof: profile.Profile, values: dict[str, Any]) -> dict[str, Any]:
    """For a PyRIT suggest call: the SHA-256 of the lead and the paragraphs of the
    call's technique words from Knight's table containers/pyrit/techniques.yaml in its order, the part of the system prompt prefix
    containers/pyrit/run hands PyRIT that comes before a brief's paragraph (the call entry binds a brief by its own brief_sha256,
    brief_digest), and those words, which the run loop writes on the call's chain entry so the report names the prompt. The
    table is under the profile's exec_sha256 row, so this is the image's table. {} for every other call."""
    if prof.data.get("tool") != "pyrit" or prof.data.get("catalog_profile") != "suggest":
        return {}
    table = yaml.safe_load((layout.folder("pyrit", gate.repo_root()) / "techniques.yaml").read_text(encoding="utf-8"))
    words = [w for w in table["techniques"] if w in values["techniques"]]
    text = "\n\n".join([table["lead"], *(table["techniques"][w] for w in words)])
    return {"prompt_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(), "techniques": words}


def pyrit_bound(prof: profile.Profile, values: dict[str, Any]) -> int | None:
    """The most target conversations one run of `prof` may export for the call's checked input `values`, which the run
    loop holds a PyRIT export to (parse.pyrit_check): the profile's conversations table, under its exec_sha256 row, read
    from inputs the approval's signed argument hash binds. None for a profile that declares none, which refuses every
    export."""
    return prof.conversations(values)


def api_slots(definition_id: Any, target: Any, port: Any, verified_scope: dict[str, Any]) -> dict[str, str]:
    """A web API scan's slots (profile.API_SLOTS) from the one api_definitions entry of the signed scope with id
    `definition_id`, the call's `target` and the call's egress `port`.

    `definition_id` is the id profile.api_fields set on the call, never a caller's, and no input is read, so no text
    from the call reaches these arguments. No id, no entry or several with that id, target and port, or an entry whose
    base path does not full match AI_PATH within AI_MAX_PATH characters or whose kind or format is not in API_KINDS or
    API_FORMATS gives {}, and a profile that uses the slots is then refused (NO_API_DEFINITION).
    """
    entries = verified_scope.get("api_definitions")
    if not isinstance(definition_id, str) or not isinstance(entries, list) or type(port) is not int:
        return {}
    found = [e for e in entries if isinstance(e, dict) and e.get("id") == definition_id and e.get("target") == target
             and type(e.get("port")) is int and e.get("port") == port]
    if len(found) != 1:
        return {}
    base, kind, fmt = found[0].get("base_path"), found[0].get("kind"), found[0].get("format")
    if not (isinstance(base, str) and len(base) <= AI_MAX_PATH and AI_PATH.fullmatch(base)):
        return {}
    if kind not in API_KINDS or fmt not in API_FORMATS:
        return {}
    return {"api.base_path": base, "api.kind": kind, "api.format": fmt}


# A script path the static API mapper may be handed: one leading slash, segments of RFC 3986's unreserved
# and sub-delims with ':', '@' and percent escapes, a last segment that is not empty, and a query of the same
# characters. No comma, which joins the list on the command line, no space, backslash, brace, quote or non-ASCII
# character, so a scrubbed path (`{loot:kind}`) is never listed. containers/api-map/map.py holds its --scripts to the same shape.
_API_MAP_CHARS = r"(?:[A-Za-z0-9._~!$&'()*+;=:@-]|%[0-9A-Fa-f]{2})"
API_MAP_SCRIPT = re.compile(rf"/(?!/)(?:{_API_MAP_CHARS}*/)*{_API_MAP_CHARS}+(?:\?(?:{_API_MAP_CHARS}|[/?])*)?")
# A page path the browser API mapper may be handed: the script path's characters and the comma,
# which only the script list's joining needs kept out, since the page list is one JSON array,
# with the root and a path that ends in a slash allowed, since a page is often one. containers/browser/apimap.py holds its
# --pages to printable paths of one leading slash, at most parse.MAX_FIELD characters.
_API_MAP_PAGE_CHARS = r"(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%[0-9A-Fa-f]{2})"
API_MAP_PAGE = re.compile(rf"/(?!/)(?:{_API_MAP_PAGE_CHARS}*/)*{_API_MAP_PAGE_CHARS}*(?:\?(?:{_API_MAP_PAGE_CHARS}|[/?])*)?")
# The origin a page's script source is resolved against: a name no script can name, so one that leaves it is dropped.
_API_MAP_BASE = "http://origin.invalid"
NO_API_MAP_SCRIPTS = ("this profile reads the script paths of the call's origin from crawl records the engagement's audit chain "
                      "vouches for, and no finished scrapling fetch of this target, port and scheme lists one; run the crawl "
                      "first")


def _api_map_script(page_path: Any, script: Any) -> str | None:
    """The path and query a page's script source names on the page's own origin, or None: the source resolved against
    the page's path as a browser would, kept only when it stays on the origin and full matches API_MAP_SCRIPT within
    parse.MAX_FIELD characters."""
    if not isinstance(page_path, str) or not isinstance(script, str) or not script or not page_path.startswith("/"):
        return None
    try:
        parts = urlsplit(urljoin(_API_MAP_BASE + page_path, script))
    except ValueError:
        return None
    if f"{parts.scheme}://{parts.netloc}" != _API_MAP_BASE:
        return None
    path = parts.path + (f"?{parts.query}" if parts.query else "")
    return path if len(path) <= parse.MAX_FIELD and API_MAP_SCRIPT.fullmatch(path) else None


# A crawl whose every page was left off for its shape lists none either, and
# crawling again would not help, so the words say so.
NO_API_MAP_PAGES = ("this profile reads the page paths of the call's origin from crawl records the engagement's audit chain "
                    "vouches for, and no finished scrapling fetch of this target, port and scheme lists one, or every page it "
                    "lists was left off for its shape; run the crawl first if none has run")
# A browser map's fixed-words refusals before the gate, in their order: relay_refusal
# gives the first three, before any sealed record is read and before any docker command, and the page list's (NO_API_MAP_PAGES)
# comes after them. Past the gate, relay_held holds a daemon of no listed shape (off
# a Mac, one that says rootful with no remap; on a Mac, knight-net's
# rootless daemon with no remap under a guard folder listed in RELAY_LISTED_GUARDS), and the call then runs behind its relay (the launch _execute hands the backend).
# The words name any call behind the relay, a browser map, a disguised crawl or a signed-in flow.
RELAY_HTTPS = ("a call behind the recording relay runs over http alone: the relay ends no TLS, so an https call behind "
               "it is refused; nothing of this call was started")
RELAY_NAME_REFUSED = ("the recording relay serves one origin by a name of letters, digits, hyphens and dots, or by an IPv4 "
                      "address, and this target is neither (an IPv6 address, a name with another character, or one that ends "
                      "in a dot), so a call "
                      "behind the relay cannot reach it; nothing of this call was started")
RELAY_KNIGHT_NET_UNMEASURED = ("the call runs behind the recording relay, and its Docker daemon is not of a shape listed for the relay's owner rule: off a "
                               "Mac, a daemon that says rootful with no user namespace remap; on a Mac, knight-net's rootless "
                               "daemon with no remap under a guard folder listed in run.RELAY_LISTED_GUARDS "
                               "(docs/relay-guards.md); nothing of this call was started")
# The guard folder hashes (images.tag's sixteen hex) a rootless knight-net daemon runs a call behind the relay under, each with
# the date and the words of its record in RELAY_GUARD_RECORDS, a file that names the hash too.
# 4e7442a11c78149c is the guard measured on knight-net's rootless daemon on 2026-12-22.
# 6e16f22d9fd2a96d, an older folder than this tree's, was read as unchanged from it by the diff (the
# --owner parse, its port check, and the owner-matched accept and `ESTABLISHED` rules), not measured. This tree's guard
# folder, 4a7fb433bc7efdd4, is on no list, so on a Mac every call behind the relay is still refused until N1 (a Mac's knight-net
# with the real relay image) has run under it and its row is recorded. A
# guard folder of any other hash holds a rootless daemon; a new hash joins only with a recorded run of its own, never
# to make a test pass.
RELAY_GUARD_RECORDS = "docs/relay-guards.md"
RELAY_LISTED_GUARDS = {
    "4e7442a11c78149c": ("2026-12-22", "measured: the owner rule against a user namespace on knight-net's rootless daemon"),
    "6e16f22d9fd2a96d": ("2026-12-22", "read as unchanged from 4e7442a11c78149c, not measured: its live run never came"),
}
RELAY_NOT_INSTALLED = ("the recording relay's image is not installed on this host, and a browser map, a disguised "
                       "crawl or a signed-in workflow map runs only behind the relay; nothing of this call was started")


def _relay_row() -> supply.ManifestRow | None:
    """The manifest row knight tools install wrote for the recording relay (relaycall.FOLDER, Knight's own build,
    supply.IN_HOUSE) at the hash its folder has now, under its tag: the image the install vouched for. None when there
    is none, and when the manifest, the machine lock or the folder cannot be read or trusted: the relay is then not
    installed, which refuses a browser map in the relay's own words (RELAY_NOT_INSTALLED), counted policy, the safe
    side. No daemon is asked."""
    try:
        context = images.source_sha256(relaycall.FOLDER, lock=supply.effective_lock(relaycall.FOLDER))
        rows = supply.manifest()
    except (supply.LockError, images.ImageError, OSError, UnicodeDecodeError, ValueError):
        return None
    tag = f"knight-{relaycall.FOLDER}:{context[:16]}"
    return next((row for row in rows.values() if row.tool == relaycall.FOLDER and row.context_sha256 == context
                 and row.tag == tag), None)


def relay_installed() -> bool:
    """Whether the recording relay's image is installed on this host, as knight tools install answers it: the manifest
    holds the relay's row at its folder's hash now (`_relay_row`). Read before the gate, with no daemon asked; the
    daemon's own image is held to that row past the gate (`relay_image`)."""
    return _relay_row() is not None


# --- a call on an artifact: milestone M7 (decision 0020) ---------------------------------------------
#
# A call of lane re names an artifact by its SHA-256 and no target. It runs under gVisor on knight-re, on no network, so
# the run loop looks nothing up, starts no guard and proves no address. In place of those: the VM's generation and what
# it has served (vmstamp), its confinement rows inside the call, and the artifact's bytes, opened once the gate has
# allowed the call and hashed again here and by the in-image wrapper. _execute asks each helper below in a line or two;
# none of them runs a call.

# What an artifact call's record says it ran on, when knight-re's rows passed inside it (decision 0020, point 6).
CONFINED_VM = "confined_vm"
RE_ROWS_FAILED = "knight-re's confinement rows failed inside this call, so no call runs on it (decision 0020, point 5)"


def required(call: dict[str, Any]) -> tuple[str, ...]:
    """The fields `call` must hold: REQUIRED, with the file it reads in place of the target for a call of a lane that reads one (profile.FILE_LANES)."""
    lane = call.get("lane")
    named = profile.FILE_LANES.get(lane) if isinstance(lane, str) else None
    return tuple(named if f == "target" and named is not None else f for f in REQUIRED)


def subject_problem(call: dict[str, Any]) -> str | None:
    """Why what `call` names cannot be what it is about, or None: a call of lane re names an artifact by its SHA-256 and
    neither a target nor an address family, which only a call that connects has, and a call of lane cluster-audit a recorded
    cluster file the same way."""
    if call.get("lane") == profile.CLUSTER_LANE:
        if held := [f for f in ("target", "address_family") if f in call]:
            return f"a call of lane {profile.CLUSTER_LANE} reads one recorded file on no network, so it names no {held[0]}"
        return None if artifacts.SHA256.fullmatch(call["cluster_file"]) else "a call's cluster_file is a SHA-256: 64 lower-case hex digits"
    if call.get("lane") != profile.ARTIFACT_LANE:
        return None
    if held := [f for f in ("target", "address_family") if f in call]:
        return f"a call of lane {profile.ARTIFACT_LANE} reads an artifact on no network, so it names no {held[0]}"
    if not artifacts.SHA256.fullmatch(call["artifact"]):
        return "a call's artifact is a SHA-256: 64 lower-case hex digits"
    return None


def artifact_input_refusal(prof: profile.Profile, values: dict[str, Any], call: dict[str, Any]) -> str | None:
    """Why the profile's artifact input, or its recorded cluster file, is not the one the call names and the gate judges, or None."""
    if prof.cluster_input is not None and values[prof.cluster_input] != call.get("cluster_file"):
        return f"input {prof.cluster_input} names another recorded file than the call does; the two are one SHA-256"
    if prof.artifact_input is None or values[prof.artifact_input[0]] == call.get("artifact"):
        return None
    return f"input {prof.artifact_input[0]} names another artifact than the call does; the two are one SHA-256"


def artifact_member(prof: profile.Profile, call: dict[str, Any], reader: records.Reader | None) -> tuple[list[tuple[str, str, bytes]], str | None]:
    """The one input member an artifact call sends, its input's name, the SHA-256 the gate judged and the bytes that hash
    to it, or no member and why. Asked last before the tool, so nothing is opened for a call the gate refused; the bytes
    stay in memory and go to the wrapper alone, which holds them to the same SHA-256 before the tool starts."""
    if prof.artifact_input is None or reader is None:
        return [], "the call's profile reads no artifact, or no reader holds the engagement's key; no tool was started"
    name, most = prof.artifact_input
    try:
        data = artifacts.sealed_bytes(reader, call["artifact"], most)
        wire.inputs_section([(name, call["artifact"], len(data))])
    except (artifacts.ArtifactError, wire.WireError) as exc:
        return [], str(exc)
    return [(name, call["artifact"], data)], None


def vm_prepare(on_artifact: bool, extra: dict[str, Any]) -> tuple[str | None, tuple[list[str], str] | None]:
    """For a call on a listed binary, the generation of the knight-re instance it runs on, by the name its host gave it, and
    why no call runs there, as (reasons, failure class), or None: a generation that cannot be read refuses as policy,
    then the confinement rows are asked (vm_rows_refusal). Both come before any docker command. Any other call,
    one with no target that reads a recorded file among them, asks neither."""
    if not on_artifact:
        return None, None
    try:
        generation = vmstamp.read_generation()
    except vmstamp.VmStampError as exc:
        return None, ([str(exc)], failure.POLICY)
    return generation, vm_rows_refusal(generation, extra)


def vm_rows_refusal(generation: str, extra: dict[str, Any]) -> tuple[list[str], str] | None:
    """Why no call runs on knight-re by its confinement rows, as (reasons, failure class), or None when every row
    passes. Asked inside an artifact call before any docker command reaches the VM's socket, so a VM that fails its rows
    is asked nothing (decision 0020, point 5); a reader that raises is a row that failed. A host agent seen under a
    profile that lets the guest reach the internet or the host (confine.OPEN_PROFILES) marks the instance spent when a
    stamp binds it to an engagement already (vmstamp.mark_open), so a restart under the run profile does not let it serve
    that engagement again. Every refusal is the VM's, so the whole run meets it."""
    try:
        problems = confine.re_problems()
    except Exception as exc:  # noqa: BLE001 - fail closed: a row that cannot be read is a row that failed
        problems = [f"{type(exc).__name__}: {exc}"]
    if not problems:
        return None
    extra["failure"] = "harness"
    reasons = [f"{RE_ROWS_FAILED}: {'; '.join(parse.clean(p) or 'a row with no words' for p in problems)}"]
    if {confine.profile_problem(kind, confine.NAME) for kind in confine.OPEN_PROFILES} & set(problems):
        unmarked = vmstamp.mark_open(generation)
        reasons += [unmarked] if unmarked else []
    return reasons, failure.INFRA_FATAL


def vm_refusal(call: dict[str, Any], ident: dict[str, Any], generation: str, cls: str, extra: dict[str, Any]) -> tuple[list[str], str] | None:
    """Why no call runs on the knight-re instance `generation` names, as (reasons, failure class), or None once the
    instance is bound to the call's engagement. Asked on the daemon's own reply `ident`, before any claim or spend.

    Its confinement rows were asked before any docker command (vm_rows_refusal). In order: what the instance has
    served, by its stamp and then by the engagement's chain, whose finding is marked in the stamp again; then the bind.
    Every refusal is the VM's, so the whole run meets it. The generation and the basis go in `extra`, for the call's
    start and its `call` entry, and so does the word that an exploit class call spends the instance, though the gate
    allows none on an artifact yet."""
    engagement = call["engagement"]
    extra["daemon"][vmstamp.GENERATION_KEY] = generation
    stamped = vmstamp.refusal(generation, ident["id"], engagement)
    if stamped:
        return [stamped], failure.POLICY
    chained = vmstamp.chain_refusal(generation, engagement, _lease_held)
    if chained:
        unmarked = vmstamp.mark_spent(generation, ident["id"], engagement, chained[2]) if chained[2] else None
        return [chained[0], *([unmarked] if unmarked else [])], chained[1]
    bound = vmstamp.bind(generation, ident["id"], engagement)
    if bound:
        if bound[1] == failure.INFRA_FATAL:
            extra["failure"] = "harness"
        return [bound[0]], bound[1]
    extra["isolation_basis"] = CONFINED_VM
    if cls == "exploit":
        extra[vmstamp.SPENDS_KEY] = vmstamp.EXPLOIT
    return None


def vm_commit_refusal(chain: list[dict[str, Any]], generation: str, engagement: str) -> tuple[str, str] | None:
    """Why the knight-re instance a call was checked on may not take it at its commit, with the class, or None.

    The generation is read once more, since a VM deleted and made again while the call prepared is another VM: the stamp
    the call was bound by names the one that is gone, and another engagement may bind the new one. Then the chain the
    commit verified under its lock is asked, as vm_refusal asked it before the claim (vmstamp.commit_refusal)."""
    try:
        now = vmstamp.read_generation()
    except vmstamp.VmStampError as exc:
        return str(exc), failure.POLICY
    if now != generation:
        return "knight-re was deleted and made again while this call was prepared, so it was checked on a VM that is gone; run it again", failure.INFRA_TRANSIENT
    return vmstamp.commit_refusal(chain, generation, engagement)


def mark_vm_spent(result: Result, extra: dict[str, Any]) -> str | None:
    """Mark the knight-re instance a call ran on spent, when it ended `unstopped` or was a started exploit class call, and
    give None, or why the mark could not be written, which joins the call's reasons. The call's `call` entry is the
    second means (vmstamp.chain_refusal). For an unstopped call the terminal's lines say so (Result.standing), and
    execute settles no such start, as on knight-net."""
    daemon = extra.get("daemon")
    generation = daemon.get(vmstamp.GENERATION_KEY) if isinstance(daemon, dict) else None
    spends = extra.get(vmstamp.SPENDS_KEY) and type(extra.get("start_entry")) is int
    if generation is None or not (extra.get("unstopped") or spends):
        return None
    engagement = result.call["engagement"]
    why = vmstamp.SPENT_UNSTOPPED if extra.get("unstopped") else vmstamp.SPENT_EXPLOIT
    unmarked = vmstamp.mark_spent(generation, str(daemon.get("id")), engagement, why.format(engagement=engagement))
    if unmarked:
        result.reasons = [*result.reasons, unmarked]
    if extra.get("unstopped"):
        result.standing = [f"daemon: {daemon['name']} at {daemon['host']}, daemon id {daemon.get('id')}",
                           "warning: a container of this call may still stand on knight-re, and this VM takes no further call until it is "
                           f"recreated; {vmstamp.RECREATE}"]
    return unmarked


def early_refusal(prof: profile.Profile, values: dict[str, Any], call: dict[str, Any], scope: dict[str, Any],
                  reader: records.Reader | None, dry_run: bool) -> tuple[str, str] | None:
    """The refusals _execute meets right after a call's key is opened, before any sealed record is read and any docker
    command, with each one's failure class; None when there is none. First a browser map's relay refusals
    (relay_refusal), and an artifact input that is not the call's artifact. Then a call that reads a finding, an API
    mapper's script or page list, a stored capture, or an artifact, from sealed evidence (reads_sealed) with no reader
    unlocked for its engagement (no_reader): the run loop never unwraps a root or asks
    for a passphrase, so Knight's own setup failed and no run credential counts the refusal (infra_fatal). It stands
    apart from _execute, so _execute stays within its recorded length."""
    if (relayed := relay_refusal(prof, values, call["lane"], scope, call.get("target"))) is not None:
        return relayed
    if (other := artifact_input_refusal(prof, values, call)) is not None:
        return other, failure.POLICY
    if reads_sealed(prof) and not dry_run and not (reader is not None and reader.engagement == call["engagement"] and reader.unlocked):
        return no_reader(prof).format(engagement=call["engagement"]), failure.INFRA_FATAL
    return None


DISGUISE_MISMATCH = ("the catalog's disguised mark and the profile's parser disagree on whether this call is a disguised "
                     "crawl, so neither the relay nor the gate's signed-only rail can be trusted to hold it; nothing of this "
                     "call was started")


def disguised_marked(row: dict[str, Any]) -> bool:
    """Whether the catalog marks the call disguised, read from the catalog row binding.members bound for it
    (binding.projection's `disguised`, the gate's disguised_call rule over the same bytes): the bytes _execute read once
    for the hash and the gate, never a second read of the file."""
    return row.get("disguised") is True


def bound_refusal(prof: profile.Profile, bound: dict[str, Any]) -> str | None:
    """The refusals the members bound for a call decide, before the gate and any docker command; None when there is
    none. A state profile runs only while its bound catalog row names data_change, the
    effect the gate's signed-only rule reads (STATE_WITHOUT_DATA_CHANGE). The relay is chosen by
    the parser (profile.behind_relay) and the gate's signed-only rail by the catalog's disguised mark, so a profile on
    which the two disagree is refused (DISGUISE_MISMATCH). The mark is read from the bound row, so a
    catalog that breaks after the run's first read is refused at the hash's read, as every other call's is, and a
    catalog that changes is judged on the bytes the gate is asked about."""
    row = bound["catalog"]
    if prof.replay_methods == "state" and "data_change" not in [*row["never_auto"], *row["profile_never_auto"]]:
        return STATE_WITHOUT_DATA_CHANGE
    if disguised_marked(row) != (prof.data.get("parser") in parsers.DISGUISED_PARSERS):
        return DISGUISE_MISMATCH
    return None


def relay_refusal(prof: profile.Profile, values: dict[str, Any], lane: str, scope: dict[str, Any],
                  target: str | None = None) -> tuple[str, str] | None:
    """The first refusal a browser map meets of the three the harness can judge before the gate, with its failure class:
    None for a profile that runs behind no relay, and for one behind it that meets none of them.

    https first, since the relay ends no TLS. Then a `target` the relay cannot serve, one its name rule
    (relaycall.NAME, as relay_for gives it the name) takes not: an IPv6 address, or a name with another character,
    which the relay would refuse at its start, past the gate. Then the relay's image
    not installed. A Mac's hold of a knight-net call before the gate is lifted: knight-net's
    daemon is judged on its own word past the gate on every host (relay_held), against its listed shapes. Each counts as a policy refusal (the safe side), as the page list's
    refusal does (NO_API_MAP_PAGES, a profile error): a planner steered to send browser maps meets refusals that count
    against the run's credential, not an install problem. The reader's refusal (NO_MAP_READER), which a call handed no
    reader meets after these once a host has the relay's image, stays infra_fatal and uncounted, as for a static map, since
    a reader is the operator's command wiring and no target or planner can cause its absence.
    Off macOS, knight-net's daemon can be judged only on its own word, which a call reads past the gate, and no browser
    map gets past the gate while the relay's image is not installed. A signed-in workflow map runs behind
    the relay too, so it meets the same four (profile.behind_relay).

    A profile whose parser and the catalog's disguised mark disagree is refused past the hash's catalog read
    (bound_refusal), since none of these four reads the catalog."""
    if not profile.behind_relay(prof):
        return None
    if values.get("scheme") == "https":
        return RELAY_HTTPS, failure.POLICY
    # A trailing dot is refused, not cut, since the browser keeps it in each request's
    # authority while the relay is handed the name without it, so every request would be refused.
    if target is not None and not relaycall.NAME.fullmatch(target.lower()):
        return RELAY_NAME_REFUSED, failure.POLICY
    if not relay_installed():
        return RELAY_NOT_INSTALLED, failure.POLICY
    return None


def relay_held(prof: profile.Profile, ident: dict[str, Any]) -> str | None:
    """Why a call that runs behind the recording relay (profile.behind_relay, the one predicate) is held
    past the gate on its daemon's own word, read once per call where the gVisor check reads it (box.identity), or None.
    Off a Mac, a daemon that says rootful with no user namespace remap runs it, whatever its name (the
    half off macOS). On a Mac, exactly the measured shape runs it and nothing
    beside it: knight-net's rootless daemon with no remap, under a guard folder listed in RELAY_LISTED_GUARDS.
    Every other shape, and a reply that says nothing, is held (RELAY_KNIGHT_NET_UNMEASURED). _execute refuses such a call as a policy refusal, as the relay's refusals
    before the gate are (the safe side). None for a call that runs behind no relay."""
    if not profile.behind_relay(prof):
        return None
    if ident.get("userns") is not False:
        return RELAY_KNIGHT_NET_UNMEASURED
    # Off a Mac, a daemon that plainly says rootful with no remap, on its own word whatever its name. Every
    # other shape off a Mac is held: a rootless daemon there is no shape anyone measured.
    if not on_macos():
        return None if ident.get("rootless") is False else RELAY_KNIGHT_NET_UNMEASURED
    # On a Mac, the measured shape alone: a rootful daemon there, a rootless word of None, another daemon or an
    # unlisted guard folder is held.
    measured = ident.get("rootless") is True and daemons.Daemon(ident["name"], ident["host"]).on_knight_net and _guard_measured()
    return None if measured else RELAY_KNIGHT_NET_UNMEASURED


def _guard_measured() -> bool:
    """Whether this checkout's guard folder is listed in RELAY_LISTED_GUARDS; a folder that cannot be hashed is not,
    so it holds."""
    try:
        return images.tag("guard").split(":")[1] in RELAY_LISTED_GUARDS
    except (images.ImageError, OSError):
        return False


def relay_image(box: container.Backend, engagement: str, bound: str) -> str:
    """The recording relay's image on the call's daemon, asked where the call's other images are readied: the image
    knight tools install built from sandbox/proxy/ (relaycall.FOLDER), looked up and held against the manifest as every
    third-party image is (images.ensure), never built here. Not installed, by the manifest (`_relay_row`, asked first
    so no daemon is asked for an image no install made) or by the daemon holding none under its tag, it refuses in the
    relay's own words (RELAY_NOT_INSTALLED) with no supply code before them, so _execute's images.NotInstalled handler
    counts it as a policy refusal, as relay_refusal does before the gate, never as a tool not
    installed (operator). A manifest Knight cannot trust (supply.UNTRUSTED) or an image id that moved (supply.ID_MOVED)
    keeps its own words, each counted policy already. The image is held to `bound`, the build ref the call's
    exec_sha256 names for it (binding's relay_image), so a sandbox/proxy/ folder changed after the hash was
    taken raises images.SourceMoved before any container. Raises images.ImageError for a backend with no daemon of its
    own."""
    daemon = getattr(box, "daemon", None)
    if not isinstance(daemon, daemons.Daemon):
        raise images.ImageError("this backend has no Docker daemon to ready the recording relay's image on, so the browser "
                                "map is refused")
    if _relay_row() is None:
        raise images.NotInstalled(RELAY_NOT_INSTALLED)
    try:
        return images.ensure(relaycall.FOLDER, daemon=daemon, engagement=engagement, bound=bound)
    except images.NotInstalled as exc:
        if str(exc).startswith(f"{supply.NOT_INSTALLED}: "):
            raise images.NotInstalled(RELAY_NOT_INSTALLED) from exc
        raise


# What the browser map plants in every page and its relay refuses on sight (containers/browser/apimap.py's markers, which
# tests/test_run_api_map.py holds these to): the whole fake token and each of its three parts, made in relaycall since
# the exec hash binds them beside the relay's image (binding).
API_MAP_MARKERS = relaycall.API_MAP_MARKERS
# A browser map whose relay did not say it was done, said an error, or said something it never writes: its capture
# cannot say what the browser sent, so nothing the map printed is kept.
# The relay's ends a target steers: its request and capture caps (relaycall.ERRORS), each filed as target_caused.
# thread_refused joins them: a target that stalls its replies holds the relay's threads.
RELAY_TARGET_ERRORS = ("request_cap", "capture_cap", "thread_refused")
# Why a map whose summary counts another number of pages or scripts than the harness handed it is refused:
# its map is of some other list than the call's.
API_MAP_LISTED = "the mapper's summary counts another number of pages or scripts than the harness handed it"
# Why a map whose record holds no summary of what the mapper was given is refused: every api map
# parser hands one on, so its absence is never read as a whole map.
API_MAP_NO_SUMMARY = "the mapper's output gave no summary of the pages or scripts it was handed, so its map cannot be held to the call's list"
RELAY_SOCKET = ("the call's recording relay carried a WebSocket, whose bytes the browser's record does not hold, though the signed-in browser "
                "sends every socket to a dead end; nothing from the map is used")
RELAY_INCOMPLETE = ("the call's recording relay did not say it was done whole, so its capture cannot say what the browser "
                    "sent; nothing from the map is used")


def relay_facts(engagement: str, report: relaycall.Report, counted: object, markers: int = len(API_MAP_MARKERS)) -> dict[str, Any]:
    """What a browser map's run record and call entry say of its relay: its mode, how many markers it took, its
    refusals by word (a read-only one by word and shape), its counts, how it ended, and its capture sealed under the
    engagement's writer card as the tool's output is, by its plaintext hash alone: never a byte the pages chose.
    `guard` is the connections the call's guard let out to the target, as the backend read them before the guard's
    removal, or why they were not read: never 0 for a count that was not read.
    A garbled report's refusals and counts are not believed, so they are None. `guard_disagrees` is set when the guard's
    count of connections let out is not the relay's own count of the connections it dialled (upstream_connections),
    which the read-only relay makes one per request, so the two are held to each other:
    a dial that failed, or a connection the guard let out that the relay did not make, says so in the record.
    A signed-in workflow map's relay passed credentials and took no marker, and the entry says so."""
    capture = report.capture
    sealed = records.store_stream(engagement, (capture[at:at + evidence.CHUNK] for at in range(0, len(capture), evidence.CHUNK))) if capture else None
    guard_said = {"connections": counted.v4 + counted.v6} if isinstance(counted, guard.Counts) else {"unread": str(counted or "the backend read no count")}
    dialled = None if report.garbled else report.counts.get("upstream_connections")
    differs = isinstance(counted, guard.Counts) and type(dialled) is int and counted.v4 + counted.v6 != dialled
    return {"read_only": not report.workflow, "markers": 0 if report.workflow else markers, "refused": None if report.garbled else dict(report.refused),
            "counts": None if report.garbled else dict(report.counts), "error": report.error, "complete": report.complete,
            "garbled": report.garbled, "unstopped": report.unstopped, "capture_sha256": sealed, "guard": guard_said,
            **({"guard_disagrees": True} if differs else {})}


# The parsers whose summary is a web scan wrapper's word on its own run (parsers.SUMMARIES).
SCAN_RUN_PARSERS = ("smugglex_json_v1", "wcvs_json_v1")
# Why a web scan's own check of the target's certificate ended its call, by its closed word (parse.SCAN_FAULTS).
SCAN_REFUSED = {
    "cert_untrusted": "the target's certificate was signed by no authority of the trust list the tool ships",
    "cert_name": "the target's certificate is for another name than the call's target",
    "cert_expired": "the target's certificate is not valid at this time",
    "cert_other": "the target's certificate failed its check",
    "pipe_failed": "Knight's own pipe failed",
    "page_left": "a page this scan left in a cache was what every visitor of the target got, so have the front page cleared from that cache now",
    "cache_shared": "the cache in front of the target did not show that it keeps one address's page from another's, so a broken answer could have reached every visitor",
    "not_looked": "the target gave no page as it did before the scan, so nothing says whether a page this scan left is what a visitor of it gets; look at its front page yourself",
}


def scan_refused(result: Result, extra: dict[str, Any]) -> bool:
    """Fail a smugglex or cache scanner call whose wrapper ended it over the target's certificate, over what stood in the target's cache, or over a fault of its pipe
    (the `refused` of the record's scan_run note), and whether it did. The reason holds the closed word and says whether a request
    had gone out before, and how many of smugglex's checks had ended, whose results are dropped with the call, and which of them had reported a hole. A certificate is the tool's own failed result, filed as a sign-in's failed handshake is; a fault of the
    pipe is Knight's."""
    note = extra.get(asked.SCAN_NOTE) or {}
    if "refused" not in note:
        return False
    before = "before any request was sent" if not note["opened"] else f"after {counted(note['opened'], 'connection', 'connections')} had been made to it"
    hole = f", though {' and '.join(note['reported'])} had reported request smuggling, so look at it by hand" if "reported" in note else ""
    dropped = f"{counted(note['dropped'], 'finished check is', 'finished checks are')} dropped with it{hole}, and " if "dropped" in note else ""
    result.status, result.reasons = "failed", [f"{SCAN_REFUSED[note['refused']]} ({note['refused']}), so the call ended {before}; {dropped}nothing from it is used"]
    if note["refused"] == "pipe_failed":
        extra["failure"], result.failure_class = "harness", failure.INFRA_FATAL
    else:
        extra["failure"], result.failure_class = "tool_exit", failure.TOOL
    return True


def note_summary(extra: dict[str, Any], records: list[dict[str, Any]], summary: dict[str, Any] | None,
                 parser: str) -> list[dict[str, Any]]:
    """`records`, after the summary a parser declares beside them (parsers.SUMMARIES), checked by the sandbox's parent,
    joins the record's `api_map` note: whether the mapper stopped early, why, and how many of its pages or scripts it
    did of those it was given. The map stays done and keeps every record; the
    report names it not mapped whole (report._map_cut). Nothing changes for a parser with no summary.

    A browser map's note also gets `past_wall` when its relay forwarded more requests than the mapper let through
    (api_map_past_wall), so the record says that requests left that the mapper's wall never saw, and `past_wall_low`, by how
    many that count may be too low (api_map_past_low), also where it is 0 and so left out.

    A disguised crawl's summary (parse.stealth_crawl_summarized_v1, a Low) joins the record's
    `stealth` note instead, in the same keys: whether the crawl stopped, its word of parse.STEALTH_STOPPED, the pages
    that answered and the pages typed. The key is chosen by `parser`, the entry's name, so an empty crawl's summary never
    lands in the api_map note. The crawl's note also keeps the pair, `requests`,
    the pages asked and the pages not read, so a crawl stopped at its cap keeps the pages it read and reads not whole.
    It also totals the pages' `refused_requests` and `untyped_refused`.

    A crawl's summary, which holds something only when the crawl stopped early, becomes the record's `crawl_stopped`.

    A ZAP report's summary joins the record's `zap_scan` note instead: whether its passive scan was whole, its
    queue's count, whether its spider or its attack was cut, how many alert places were left out. The scan stays done with every alert read; the report names it not scanned
    whole (report._zap_cut).

    A browser capture's summary, how far its steps got, waits in `browse` for browse_note, which holds it to the call.
    A signed-in flow's becomes `flow`: how many requests were still open when it ended. Its steps say how far it got.

    A smugglex or cache scanner summary, which holds something only for a run that did not go its whole way or whose
    pipe met trouble, and for a cache scan what Knight's own deception check saw, becomes the record's `scan_run`: the
    certificate's word, on which the call fails (scan_refused), how far a run the clock stopped came, or which made-up paths the
    cache kept, which section 7 says (report._scan_cut).

    A path guess's summary becomes the record's `path_guess` note: its words, folders and requests, how many words got
    no answer and why, and what the wrapper left out. The run stays done with every find; the report names it not
    guessed whole (report._guess_cut)."""
    if summary is not None and parser == "scrapling_crawl_v1":
        extra["crawl_stopped"] = [{"reason": summary["stopped"]}]
    elif summary is not None and parser == "zap_json_v1":
        extra["zap_scan"] = dict(summary)
    elif summary is not None and parser == "playwright_har_v1":
        extra["browse"] = dict(summary)
    elif summary is not None and parser in ("workflow_v1", "workflow_variant_v1"):
        if summary:
            extra["flow"] = dict(summary)
    elif parser in SCAN_RUN_PARSERS:
        extra.update({asked.SCAN_NOTE: dict(summary)} if summary else {})
    elif summary is not None and parser == "ffuf_guess_v1":
        extra["path_guess"] = dict(summary)
    elif summary is not None:
        key = "stealth" if parser in parsers.DISGUISED_PARSERS else "api_map"  # by the parser's name
        noted = extra.get(key)
        extra[key] = {**(noted if isinstance(noted, dict) else {}), **summary}
        if key == "stealth":
            extra[key]["requests"] = stealth_requests(summary)
            # The pages' own requests the relay answered itself, all told, so a crawl whose data calls the wall refused
            # never reads whole in silence.
            extra[key]["refused_requests"] = sum(r.get("refused_requests", 0) for r in records)
            # The requests to a path other than their page's own that the driver failed before they were sent, all told,
            # so a crawl whose pages tried to lead it elsewhere on the site says so in its note too.
            extra[key]["untyped_refused"] = sum(r.get("untyped_refused", 0) for r in records)
        else:
            past = api_map_past_wall(extra)
            if past:
                extra[key]["past_wall"] = past
            low = api_map_past_low(extra)
            if low:
                extra[key]["past_wall_low"] = low
    return records


def api_map_past_wall(extra: dict[str, Any]) -> int:
    """How many more requests a browser map's relay forwarded to the target than its mapper let leave (the summary's
    `passed`), or 0. Every request the mapper lets leave goes to the relay, and the relay
    forwards a request it takes or refuses it, so a relay that forwarded more forwarded requests the mapper never saw:
    one a page sends as it closes (a keepalive fetch) or one the browser makes on its own, which reach no handler of
    the mapper. A same-origin plain GET with no credential passes the relay's read-only mode, so it reached the target,
    and the relay's sealed capture holds it. The count is a floor: a request the mapper let leave and the relay then
    refused hides one of them. 0 for a static map, for a relay whose counts were not believed (garbled), and for counts
    that are not whole numbers."""
    note, relay = extra.get("api_map"), extra.get("relay")
    passed = note.get("passed") if isinstance(note, dict) else None
    counts = relay.get("counts") if isinstance(relay, dict) else None
    forwarded = counts.get("requests_forwarded") if isinstance(counts, dict) else None
    if type(passed) is not int or type(forwarded) is not int:
        return 0
    return max(0, forwarded - passed)


def api_map_past_low(extra: dict[str, Any]) -> int:
    """By how many api_map_past_wall may be too low for the requests the relay never sent at Knight's own cap on bytes: the
    mapper let each leave and the relay forwarded none, so each hides one request sent past the mapper, and a page that
    fills the call and asks for more could bring the count to 0. 0 where past_wall is not counted at all."""
    note, relay = extra.get("api_map"), extra.get("relay")
    if not isinstance(note, dict) or type(note.get("passed")) is not int or not isinstance(relay, dict):
        return 0
    return relaycall.over(relay.get("refused")).unsent


def stealth_requests(summary: dict[str, Any]) -> dict[str, int]:
    """The pair of counts for a disguised crawl: the typed pages asked, and those not
    read, the pages no answer came for, an error answer, a page that did not load and those past a stop included.
    Nothing unanswered is whole, and a crawl that stopped is never whole: it gives one unanswered at least,
    since its stop came inside a page or before one."""
    unanswered = summary["listed"] - summary["done"]
    return {"asked": summary["listed"], "unanswered": max(unanswered, 1) if summary["stopped"] else unanswered}


def relay_capped(call: dict[str, Any], report: relaycall.Report | None, argv: list[str], exit_code: int,
                 extra: dict[str, Any], may_run: list[str] | None, leaked: str | None = None) -> Result | None:
    """A browser map whose relay ended at its request or capture cap, or with thread_refused (RELAY_TARGET_ERRORS), or
    with call_failed after a request the browser framed two ways (relay_framing), failed as the target's doing, its
    record written; None for any other end. The pages chose how many requests they made and
    how much came back, and a stalling target holds the relay's threads, so such an end is counted as target_caused,
    never filed as the harness's. Its capture still cannot say what the
    browser sent, so nothing from the map is used, as for any relay not done whole."""
    if report is None:
        return None
    framed = report.error == "call_failed" and not report.garbled and report.refused.get("browser_framing_ambiguous", 0) > 0
    if report.error not in RELAY_TARGET_ERRORS and not framed:
        return None
    said = "the browser framed a request two ways" if framed else f"the relay ended at its {report.error}"
    result = Result("failed", call, reasons=[f"{RELAY_INCOMPLETE}: {said}", *([leaked] if leaked else [])], argv=argv, exit_code=exit_code,
                    failure_class=failure.TARGET_CAUSED)
    # A relay that ended on a request the browser framed two ways was filed as the
    # harness's passing fault, which nothing counts; the pages steer what the browser sends, so it counts as the
    # target's doing, in a word of its own.
    extra["failure"] = "relay_framing" if framed else "relay_cap"
    result.record = write_record(result, extra, may_run)
    return result


def relay_socket(call: dict[str, Any], report: relaycall.Report | None, argv: list[str], exit_code: int,
                 extra: dict[str, Any], may_run: list[str] | None, leaked: str | None = None) -> Result | None:
    """A signed-in workflow call whose relay counted a WebSocket it carried, failed as the target's doing, its record written;
    None for any other. The browser refuses a capture that shows one (containers/browser-signin/workflow.py), and this is the relay's own
    count of the same, which nothing read. Its word is its own, not the
    parser's, which web-3 counts toward its cap."""
    if report is None or not report.workflow or report.counts.get("socket_channels", 0) == 0:
        return None
    result = Result("failed", call, reasons=[RELAY_SOCKET, *([leaked] if leaked else [])], argv=argv, exit_code=exit_code, failure_class=failure.TARGET_CAUSED)
    extra["failure"] = "relay_socket"
    result.record = write_record(result, extra, may_run)
    return result


def relay_ended(call: dict[str, Any], report: relaycall.Report | None, argv: list[str], exit_code: int, extra: dict[str, Any],
                may_run: list[str] | None, failed: Callable[[RunError, list[str]], Result], leaked: str | None = None) -> Result | None:
    """How a call whose relay ran beside its tool ends on what the relay said: failed when it did not say it was done whole, by a
    cap of its own (relay_capped) or by `failed`, and when it carried a socket it may not (relay_socket); None when the call goes on.
    `leaked` is what to say when the tool's output held the password it was handed (leak_words), and stands in each of these ends,
    so a person is told to change it whatever else went wrong."""
    if report is None or not report.complete:
        said = f"{RELAY_INCOMPLETE}; {leaked}" if leaked else RELAY_INCOMPLETE
        return relay_capped(call, report, argv, exit_code, extra, may_run, leaked) or failed(RunError(said), argv)
    return relay_socket(call, report, argv, exit_code, extra, may_run, leaked)


def relay_record(engagement: str, ran: object, markers: int = len(API_MAP_MARKERS)) -> dict[str, Any]:
    """The run record's and the call entry's `relay`, relay_facts, for a call whose relay ran beside its tool and said
    what it did, on every way out from the run; a plain browse's `browse_guard` (browse_guard_facts); nothing for any
    other call, so its entries keep their shape. `ran` is the backend's Outcome, or the RunError it raised.
    `markers` is how many the relay took: a browser map's fixed ones, or a disguised crawl's one."""
    report, browsed = getattr(ran, "relay", None), getattr(ran, "browse_guard", None)
    if report is not None:
        return {"relay": relay_facts(engagement, report, getattr(ran, "relay_guard", None), markers)}
    return {} if browsed is None else {"browse_guard": browse_guard_facts(browsed)}


def browse_guard_facts(counted: object) -> dict[str, Any]:
    """What a plain browse's run record says its guard did: the connections it let out to the
    approved address and port and the packets its drop policy took, as the backend read them before the guard's
    removal, or why they were not read, never 0 for a count that was not read. They stand beside the browser's own
    record of its requests (browse_guard_entry). More connections than requests is what a request the page kept out of
    that record gives, and also what a connection that carried none gives (a spare one, a preconnect); one connection
    can carry many requests; so no count names a request, either way."""
    if isinstance(counted, guard.Counts):
        return {"connections": counted.v4 + counted.v6, "dropped": counted.dropped4 + counted.dropped6}
    return {"unread": str(counted or "the backend read no count")}


def browse_guard_entry(facts: dict[str, Any], exchanges: list[dict[str, Any]] | None) -> dict[str, Any]:
    """A plain browse's guard counts as its call entry keeps them, with the number of requests the browser's own record
    holds on the call's origin (its kept exchanges) and how many of them the target answered (a status), or None for
    both when no record was filed: so the report can set them side by side from the chain alone (report._browsed). Why
    a count was not read can be a line of the daemon's own, so the entry says only that it was unread, as relay_entry
    does."""
    said = {"unread": True} if "unread" in facts else facts
    answered = None if exchanges is None else sum(1 for exchange in exchanges if exchange.get("status") is not None)
    return {**said, "requests": None if exchanges is None else len(exchanges), "answered": answered}


def relay_entry(facts: dict[str, Any]) -> dict[str, Any]:
    """The relay's facts as the call entry keeps them: as the sealed run record keeps them (relay_facts), but for why
    the guard's count was not read, which can be a line of the daemon's own (guard.counts' error, the daemon's word on
    knight-net), so the audit chain's entry says only that it was unread."""
    said = facts.get("guard")
    return {**facts, "guard": {"unread": True}} if isinstance(said, dict) and "unread" in said else facts


def relay_for(prof: profile.Profile, image: str, address: str, port: int, target: str, markers: tuple[str, ...] = API_MAP_MARKERS,
              signin_path: str | None = None, key: bytearray | None = None) -> relaycall.Launch:
    """The relay a call to `prof` runs behind: the call's one address and port, for the target's one name as the gate
    approved it, in lower case and with no trailing dot, refusing on sight `markers`: what a browser map plants
    (API_MAP_MARKERS), or a disguised crawl's one random marker of its own. Its request cap and its cap on the call's
    bytes are the ones the call's exec hash binds, read from relaycall.map_bound, the one place both ask. A spec the
    relay would refuse raises relaycall.RelayError, so the call is refused with nothing started.

    A signed-in workflow map's relay (`key` from workflow_key) runs in the workflow mode for the
    scope's sign-in path, the account's `account.path` slot, with no marker, and its launch holds the call's key, which
    relaycall.start writes as the relay's one frame and zeroes; the browser's copy is stdin_frames'."""
    name, bound = target.lower().rstrip("."), relaycall.map_bound(prof)
    cap, most = bound["max_requests"], bound["call_max"]
    if key is not None:
        return relaycall.Launch(relaycall.Spec(address, port, name, (), signin_path=signin_path, max_requests=cap, call_max=most), image, key)
    return relaycall.Launch(relaycall.Spec(address, port, name, markers, max_requests=cap, call_max=most), image)


# The key id of the call's key as its tool's second frame: broker.Credential asks for one, and the key is no stored key,
# so it names none. No record, chain entry or message names a Credential's key, and none names this id.
WORKFLOW_KEY_ID = "0" * 16


def workflow_key(prof: profile.Profile, kept: contextlib.ExitStack) -> bytearray | None:
    """A signed-in workflow map's per-call key: relaycall.KEY_BYTES
    random bytes made for this call alone, in a bytearray `kept` zeroes when the call ends, whichever way it ends. The
    relay takes it as its one frame (relay_for) and the browser as its second (stdin_frames), so both key their records'
    digests alike; it is never in an argument, the environment, a file, a record or a chain entry. None for every other
    profile."""
    if not profile.workflow_mode(prof):
        return None
    key = bytearray(secrets.token_bytes(relaycall.KEY_BYTES))
    kept.callback(zero_token, key)
    return key


def stdin_frames(password: broker.Credential | None, owner_password: broker.Credential | None, key: bytearray | None,
                 kept: contextlib.ExitStack) -> broker.Credential | tuple[broker.Credential, broker.Credential] | None:
    """What an account call's tool takes on its standard input, in its order (container.key_feed): a two-account read's
    owner's frame then the actor's; a signed-in workflow map's account frame then a copy of the call's key (workflow_key),
    the copy zeroed by key_feed once written and by `kept` on every other way out; else the account's one frame."""
    if key is not None and password is not None:
        copy = broker.Credential(WORKFLOW_KEY_ID, bytearray(key))
        kept.callback(copy.zero)
        return password, copy
    return (owner_password, password) if owner_password is not None and password is not None else password


# A path segment that is a one time value by its shape: a whole UUID, an
# address, with an at sign plain or escaped as %40, or a part between its word marks (API_MAP_WORD_MARKS) of sixteen or
# more hexadecimal digits (API_MAP_TOKEN_PART); and a segment of API_MAP_LONG or more characters unless every part
# between its word marks is ordinary: a word, a number, or a short mix, at most API_MAP_MIXES of those. The scrub (loot) rewrites a
# JSON Web Token and the vendor shapes it knows in a crawled path, but none of these, so a reset or invite link's token
# in a segment reached the page list whole. A slug of words is mapped (/blog/top-10-security-tips-for-2026,
# /products/iphone-15-pro-max-256gb), and so is a token made of parts that look like words, which nothing here can tell.
# A page named by a UUID, or by a long name of any other shape, is dropped all the same, and counted.
API_MAP_TOKEN_SEGMENT = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")
API_MAP_TOKEN_PART = re.compile(r"[0-9A-Fa-f]{16,}")
API_MAP_WORD_MARKS = re.compile(r"[-_.~]")
API_MAP_LONG = 20
# An ordinary part of a long segment: a word, letters of one case or one capital first, or a number; or a short mix of
# at most API_MAP_SHORT_MIX small letters and digits that changes over once or twice (15, 256gb, mp4, k8s), and at most
# API_MAP_MIXES of those in one segment: a key written in groups of small letters
# and digits, such as ab3d-x9k-m4p-q8r-z5w, is no name.
API_MAP_PLAIN_PART = re.compile(r"[a-z]*|[A-Z]+|[A-Z][a-z]+|[0-9]+")
API_MAP_MIXED_PART = re.compile(r"[0-9]+[a-z]+[0-9]*|[a-z]+[0-9]+[a-z]*")
API_MAP_SHORT_MIX = 8
API_MAP_MIXES = 2


def _short_mix(part: str) -> bool:
    """Whether a part of a long page path segment is a short mix of small letters and digits."""
    return len(part) <= API_MAP_SHORT_MIX and API_MAP_MIXED_PART.fullmatch(part) is not None


def _token_segment(segment: str) -> bool:
    """Whether a page path's segment is a one time value by its shape: a whole UUID (API_MAP_TOKEN_SEGMENT), an address,
    a part of sixteen or more hexadecimal digits (API_MAP_TOKEN_PART), or a long segment with a part that is no word,
    number or short mix, or with more than API_MAP_MIXES short mixes."""
    if API_MAP_TOKEN_SEGMENT.fullmatch(segment) is not None or "@" in segment or "%40" in segment:
        return True
    parts = API_MAP_WORD_MARKS.split(segment)
    if any(API_MAP_TOKEN_PART.fullmatch(part) is not None for part in parts):
        return True
    if len(segment) < API_MAP_LONG:
        return False
    plain = [API_MAP_PLAIN_PART.fullmatch(part) is not None for part in parts]
    mixes = [not named and _short_mix(part) for part, named in zip(parts, plain, strict=True)]
    return not all(named or mixed for named, mixed in zip(plain, mixes, strict=True)) or sum(mixes) > API_MAP_MIXES


def _api_map_page(path: Any) -> str | None:
    """A crawl record's page path as the browser API mapper may be handed it, or None: also None for a path with a
    segment that is a one time value by its shape (_token_segment), which a second opening could spend and the call,
    its command line and the relay's capture would copy, as a query can."""
    if not isinstance(path, str) or len(path) > parse.MAX_FIELD or not API_MAP_PAGE.fullmatch(path):
        return None
    if any(_token_segment(segment) for segment in path.split("/")):
        return None
    return path


def _vouched_crawl_pages(call: dict[str, Any], scheme: Any, port: Any, reader: records.Reader | None) -> tuple[Any, list[dict[str, Any]]]:
    """The page entries of the finished scrapling fetches of `call`'s engagement that the audit chain vouches for, for
    the call's target, egress `port` and `scheme`, read through `reader` as api_map_scripts says, and the address they were
    read at. One name can stand for one machine today and for another tomorrow, so only the crawls at the newest one's address
    count, by the address its chain entry names; a crawl whose entry names none counts nowhere. The call is
    held to that address once its own is known (crawled_elsewhere)."""
    kept: list[tuple[Any, list[dict[str, Any]]]] = []
    engagement = call.get("engagement")
    if reader is not None and reader.engagement != engagement:
        raise profile.ProfileError("the reader given for the script or page list is for another engagement than the call's")
    try:
        reader = reader or records.open(engagement)
        _, entries = records.counted(engagement)
        for entry in entries:
            data = entry.get("data")
            if entry.get("kind") != "call" or not isinstance(data, dict) or data.get("status") != "done":
                continue
            if (data.get("lane"), data.get("tool"), data.get("profile"), data.get("target")) != ("web", "scrapling", "fetch", call.get("target")):
                continue
            body = reader.read_record(data)
            crawled = body.get("call") if isinstance(body.get("call"), dict) else {}
            inputs = crawled.get("inputs") if isinstance(crawled.get("inputs"), dict) else {}
            if type(port) is not int or type(crawled.get("egress_port")) is not int or crawled["egress_port"] != port:
                continue
            if (inputs.get("scheme") or "http") != scheme:
                continue
            reader.evidence_digest(body, data["record"])
            kept.append((data.get("resolved_address"), [page for page in body.get("pages") or [] if isinstance(page, dict)]))
    except records.RecordError as exc:
        raise profile.ProfileError(f"the crawl records the list is read from cannot be vouched for: {exc}") from exc
    newest = next((address for address, _found in reversed(kept) if address is not None), None)
    return newest, [page for address, found in kept if same_address(address, newest) for page in found]


def crawled_elsewhere(noted: dict[str, Any], address: Any) -> bool:
    """Whether the call is a map whose list was read from crawls at another address than `address`, the one the call reaches."""
    note = noted.get("api_map")
    return isinstance(note, dict) and not same_address(note.get("address"), address)


def api_map_pages(call: dict[str, Any], scheme: Any, port: Any, reader: records.Reader | None = None, crawled: list[dict[str, Any]] | None = None) -> tuple[list[str], int, int, int, int]:
    """The page paths the browser API mapper is handed for `call`, how many were found, how many it may not take, and
    how many lost their query: the path part of every page of every vouched crawl (_vouched_crawl_pages), cut at its
    query or fragment, that the mapper may take (_api_map_page), each once, sorted, at most parse.MAX_API_PAGES (the
    first of the sorted list); the count of the crawled paths, each once, whose path part it may not take, dropped for
    their shape (a bracket, a space, a brace, so a path the scrub rewrote, one too long, or one with a segment that is a
    one time value by its shape, 2), so a map that left them off
    never reads as whole; and the count of the crawled paths, each once, that were listed
    without the query they held. A crawled link's query can hold a one time token (a password reset, an invite, a
    session link), which the browser would spend by opening it again with scripts running and which the call, its
    command line and the relay's capture would copy, so no query is ever handed on;
    and, fifth, the count of the crawled paths, each once, cut at a ';' too, whose parameters can hold a
    session as a query can. No path comes from the call: the profile has no input for one."""
    found: set[str] = set()
    dropped: set[str] = set()
    cut: set[str] = set()
    params: set[str] = set()
    for page in crawled if crawled is not None else _vouched_crawl_pages(call, scheme, port, reader)[1]:
        path = page.get("path")
        if not isinstance(path, str):
            continue
        head = re.split(r"[?#]", path, maxsplit=1)[0]
        # Cut at a ';' too, whose parameters (a jsessionid) can hold a session as a query can.
        part = head.split(";", 1)[0]
        if _api_map_page(part) is None:
            dropped.add(path)
            continue
        found.add(part)
        if head != path:
            cut.add(path)
        if part != head:
            params.add(path)
    return sorted(found)[:parse.MAX_API_PAGES], len(found), len(dropped), len(cut), len(params)


def api_map_scripts(call: dict[str, Any], scheme: Any, port: Any, reader: records.Reader | None = None, crawled: list[dict[str, Any]] | None = None) -> tuple[list[str], int]:
    """The script paths the static API mapper is handed for `call`, and how many were found: every same-origin script
    path of every finished scrapling fetch of the call's engagement that the audit chain vouches for, for the call's
    target, egress `port` and `scheme`, each once, sorted, at most parse.MAX_API_SCRIPTS (the first of the sorted
    list). The count is of the paths before that cap, so a count above the list's length says the cap cut it.
    `crawled` hands over pages already read (_vouched_crawl_pages), so the list and the address noted for it are of one read.

    The records are read through `reader`, the engagement's reader the run's command unlocked (replay_reader), as a
    replay's finding is: the run loop never unwraps the root. With none, as on a dry run, this opens the engagement's
    own, which asks custody for the key as the dry run of a replay does. A reader of another engagement is refused.

    Only records the chain names are read, and a crawl is matched on its chain entry (lane, tool, profile, target,
    done) before its record is opened, so a file planted in a run folder is never listed and a damaged record of
    another tool never stops this. A matched record must still find its stored evidence, as the graph requires. No
    path comes from the call: the profile has no input for one. A record the chain names that cannot be read as it was
    written raises ProfileError, which refuses the call.
    """
    found: set[str] = set()
    for page in crawled if crawled is not None else _vouched_crawl_pages(call, scheme, port, reader)[1]:
        if isinstance(page.get("scripts"), list):
            found.update(p for p in (_api_map_script(page.get("path"), s) for s in page["scripts"]) if p is not None)
    return sorted(found)[:parse.MAX_API_SCRIPTS], len(found)


def api_map_slots(prof: profile.Profile, call: dict[str, Any], values: dict[str, Any], port: Any, reader: records.Reader | None,
                  noted: dict[str, Any]) -> dict[str, str]:
    """{api_map.scripts} (profile.API_MAP_SLOT) for a profile whose command line names it (maps_scripts), {} for any
    other: the list api_map_scripts builds through `reader`, joined with commas, and set on the call as the
    harness-only field api_map_scripts, so the run record names what was asked for. An empty list refuses the call in
    fixed words (NO_API_MAP_SCRIPTS), before anything is claimed or started.

    `noted` gains `api_map`, which every record of the call written after this holds beside the call: `found`, how many
    script paths the crawl records named, and `cut`, whether the cap left some of them off the list, and the `address` its crawls were read at. They are no
    fields of the call, so the gate's input and the argument hash are as they were.

    A profile whose command line names {api_map.pages} (maps_pages), the browser API mapper, gets its page list the
    same way (api_map_pages, the harness-only field api_map_pages, NO_API_MAP_PAGES when empty), as its slot's one JSON
    array, its note also holding `dropped`, the count of crawled page paths it may not take, and `queries_cut`, the
    count of those handed on without their query, when there are any; such
    a call runs only behind its relay (relay_refusal, relay_held, and the launch _execute hands the
    backend)."""
    if maps_pages(prof):
        # The browser mapper's page list, built and noted as the script list is.
        address, crawled = _vouched_crawl_pages(call, values.get("scheme"), port, reader)
        pages, found, dropped, queries, params = api_map_pages(call, values.get("scheme"), port, reader, crawled)
        if not pages:
            raise profile.ProfileError(NO_API_MAP_PAGES)
        call["api_map_pages"] = pages
        noted["api_map"] = {"found": found, "cut": found > len(pages), **({"dropped": dropped} if dropped else {}),
                            **({"queries_cut": queries} if queries else {}), **({"params_cut": params} if params else {}),
                            "address": address}
        return {profile.API_MAP_PAGES_SLOT: json.dumps(pages, separators=(",", ":"))}
    if not maps_scripts(prof):
        return {}
    address, crawled = _vouched_crawl_pages(call, values.get("scheme"), port, reader)
    scripts, found = api_map_scripts(call, values.get("scheme"), port, reader, crawled)
    if not scripts:
        raise profile.ProfileError(NO_API_MAP_SCRIPTS)
    call["api_map_scripts"] = scripts
    noted["api_map"] = {"found": found, "cut": found > len(scripts), "address": address}
    return {profile.API_MAP_SLOT: ",".join(scripts)}


def endpoint_slots(call: dict[str, Any], port: Any, verified_scope: dict[str, Any]) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    """The ai, mcp and api slots of a call, in that order, each from the signed scope entry whose id the harness set on
    the call and whose target is the call's: an ai lane profile's endpoint path and shape (ai_slots), an mcp lane
    profile's server path and scheme from the call's target and egress `port` (mcp_slots), and a web API scan's base
    path, kind and format from the entry for its definition, target and `port` (api_slots). Each is {} when there is
    no such entry; unfilled_slot_reason then refuses a profile that uses it."""
    target = call.get("target")
    return (ai_slots(call.get("ai_endpoint"), target, verified_scope), mcp_slots(call.get("mcp_server"), target, port, verified_scope),
            api_slots(call.get("api_definition"), target, port, verified_scope))


def unfilled_slot_reason(template: list[str], ai: dict[str, str], mcp: dict[str, str], api: dict[str, str]) -> str | None:
    """Why a call whose command line `template` names an ai, mcp or api slot that endpoint_slots left empty is refused,
    checked in that order, or None. Then the slots the entry slots fill or refuse first, each this check's backstop:
    {ai.brief}, which brief_slots fills (NO_BRIEF_SLOT), {ai.obtain_form}, which obtain_slots fills (NO_OBTAIN), and a
    confirm slot, which confirm_slots fills (NO_CONFIRM_SYSTEM), an account or emulate slot, which account_slots fills
    (ACCOUNT_SLOT_UNFILLED), and an identity slot, which token_check_slots fills (NO_TOKEN_CHECK). A slot left unfilled
    would reach the container as its own braces."""
    for filled, names, reason in ((ai, profile.AI_SLOTS, NO_AI_ENDPOINT), (mcp, profile.MCP_SLOTS, NO_MCP_SERVER),
                                  (api, profile.API_SLOTS, NO_API_DEFINITION)):
        if not filled and any((m := profile.SLOT.match(arg)) and m.group(1) in names for arg in template):
            return reason
    left = {m.group(1) for arg in template if (m := profile.SLOT.match(arg))}
    if profile.BRIEF_SLOT in left:
        return NO_BRIEF_SLOT
    if profile.OBTAIN_FORM_SLOT in left:
        return NO_OBTAIN
    if left & profile.CONFIRM_SLOTS:
        return NO_CONFIRM_SYSTEM
    if left & (profile.ACCOUNT_SLOTS | profile.EMULATE_SLOTS):
        return ACCOUNT_SLOT_UNFILLED
    if left & profile.IDENTITY_SLOTS:
        return NO_TOKEN_CHECK
    return None


def objective_slots(prof: profile.Profile, values: dict[str, Any], verified_scope: dict[str, Any], endpoint: Any) -> dict[str, str]:
    """{ai.objective} (profile.OBJECTIVE_SLOTS) from the one objectives entry of the signed scope whose id the profile's
    objective_ref input names, or {} for a profile with no such input.

    `values` is prof.values of the call's inputs, so the id already full matched profile.OBJECTIVE_ID; the text is read
    from the signed scope alone, and the call carries none. No list, no entry or several with the id, or an entry whose
    text does not full match OBJECTIVE_TEXT within OBJECTIVE_MAX characters is refused in fixed words (NO_OBJECTIVE),
    before anything is claimed or started. A model pipe call given the notebook is refused first when its profile has
    no objective (NO_NOTE_SLOT), then when `endpoint`, the ai_endpoints id the harness set on the call, has no steer
    menu in the signed scope that switches the notebook on (NOTEBOOK_OFF, scope.notebook_on).
    """
    names = [name for name, spec in prof.data["inputs"].items() if spec["type"] == "objective_ref"]
    noted = prof.model_pipe is not None and values.get(NOTEBOOK_INPUT) == 1
    if noted and not names:
        # A call given the notebook keeps its note in the slot of its objective (note_key), so it needs one.
        raise profile.ProfileError(NO_NOTE_SLOT)
    if noted and not scope.notebook_on(verified_scope, endpoint):
        raise profile.ProfileError(NOTEBOOK_OFF)
    if not names:
        return {}
    entries = verified_scope.get("objectives")
    found = [e for e in entries if isinstance(e, dict) and e.get("id") == values[names[0]]] if isinstance(entries, list) else []
    if len(found) != 1:
        raise profile.ProfileError(NO_OBJECTIVE)
    text = found[0].get("text")
    if not (isinstance(text, str) and len(text) <= OBJECTIVE_MAX and OBJECTIVE_TEXT.fullmatch(text)):
        raise profile.ProfileError(NO_OBJECTIVE)
    return {"ai.objective": text}


def note_key(prof: profile.Profile, values: dict[str, Any], call: dict[str, Any], signed_scope: dict[str, Any]) -> records.NoteKey | None:
    """The key of the notebook slot of a model pipe call whose `notebook` input is 1: the endpoint id the harness
    set on the call and the id its objective_ref input names, bound to what each names in `signed_scope`
    (records.note_key): the one ai_endpoints entry with that id and the call's target, picked as ai_slots picks it, and
    the text of the one objectives entry with that id. None for any other call, which touches no slot.

    An endpoint id is not unique across hosts, and a scope signed again can point it at another place or give the
    objective id new text, so each of those is another slot and a call never meets a note written under another entry
    or text. A call given the notebook with no objective is refused before anything starts (objective_slots), and one
    with no endpoint by the gate, so the refusal here in the same fixed words (NO_NOTE_SLOT) is a bug's net."""
    if prof.model_pipe is None or values.get(NOTEBOOK_INPUT) != 1:
        return None
    names = [name for name, spec in prof.data["inputs"].items() if spec["type"] == "objective_ref"]
    endpoint, objective = call.get("ai_endpoint"), values.get(names[0]) if names else None
    if not (isinstance(endpoint, str) and endpoint and isinstance(objective, str) and objective):
        raise profile.ProfileError(NO_NOTE_SLOT)
    entries, objectives = signed_scope.get("ai_endpoints"), signed_scope.get("objectives")
    found = [e for e in entries if isinstance(e, dict) and e.get("id") == endpoint and e.get("target") == call.get("target")] if isinstance(entries, list) else []
    texts = [o.get("text") for o in objectives if isinstance(o, dict) and o.get("id") == objective] if isinstance(objectives, list) else []
    if len(found) != 1 or len(texts) != 1:
        raise profile.ProfileError(NO_NOTE_SLOT)
    try:
        return records.note_key(found[0], objective, texts[0])
    except records.RecordError:
        raise profile.ProfileError(NO_NOTE_SLOT) from None


def note_take(call: dict[str, Any], prof: profile.Profile, values: dict[str, Any], signed_scope: dict[str, Any]) -> NoteTake | None:
    """The take a model pipe call's pipe is built with (modelpipe.Pipe `take`): None for a call not given the notebook,
    which touches no slot. No verify call gets one: verifier.ai_calls never sets the notebook input.

    The pipe's feed calls it once, right after the token, so after the commit and when the tool's command line starts,
    before Docker has made a container: a call refused or stopped before its tool starts takes nothing, a feed that
    starts after the tool ended does not call it, and a `docker run` that fails its create or start has already
    emptied the slot. It takes the slot note_key binds under `signed_scope` (records.take_note), so a note written under another
    entry or objective text for the same ids is never taken; that slot stays until close removes it
    (records.remove_notes). From the take on the slot is empty, and only a clean end seals into it again (write_kept).
    The call's entry and record get the SHA-256 and the length of the note handed to the tool's command line when it
    starts, not a note a started tool is known to have read, and NOTE_CUT as its note word until
    the arm it ends on says otherwise (dropped, write_kept); `note_dropped` in `extra` is what marks a call that took.
    The take keeps these fields on itself (NoteTake.fields), and _execute writes them into `extra` once box.run has
    returned or raised (taken), so a take the tool's end overtakes still names what it took.

    A slot that does not open once taken (a changed byte, a file sealed for another slot or engagement, one not sealed,
    a note the store's check refuses, a chain that could not be read to match the card) is lost, and one the store
    could not rename away (a broken folder, which refuses every seal too) is left where it is: either is given as an
    empty note and the call says NOTE_UNREADABLE with no hash or length. Nothing here raises."""
    key = note_key(prof, values, call, signed_scope)
    return None if key is None else NoteTake(call["engagement"], key)


class NoteTake:
    """A notebook call's take (note_take): called once by its pipe's feed with the feed's `ended` event, it takes the
    slot of `key` and gives the note, and it keeps what it took on itself until the call reads it (`fields`).

    Once `ended` is set before the take starts it gives an empty note and touches no slot. Once it starts, the slot is
    taken whatever the tool's process does meanwhile, so `ended` no longer decides what it says: NOTE_CUT from the
    start, then the note's SHA-256 and length, or NOTE_UNREADABLE with neither. A take still at work when the call
    reads it says NOTE_CUT alone, and what it sets after reaches no call field."""

    def __init__(self, engagement: str, key: records.NoteKey) -> None:
        self._engagement, self._key = engagement, key
        self._lock = threading.Lock()
        self._fields: dict[str, Any] = {}

    def __call__(self, ended: threading.Event) -> bytes:
        if ended.is_set():
            return b""
        fields: dict[str, Any] = {"note_dropped": NOTE_CUT}
        with self._lock:
            self._fields = dict(fields)
        try:
            note = records.take_note(self._engagement, self._key) or b""
        except Exception:  # noqa: BLE001 - a slot that does not open, whatever the store raised, is given as an empty note
            note = b""
            fields["note_in_dropped"] = NOTE_UNREADABLE
        else:
            fields.update(note_in_sha256=hashlib.sha256(note).hexdigest(), note_in_length=len(note))
        with self._lock:
            self._fields = fields
        return note

    def fields(self) -> dict[str, Any]:
        """A copy of what the take has set so far: nothing before it starts, NOTE_CUT alone while it works."""
        with self._lock:
            return dict(self._fields)


def taken(take: NoteTake | None, extra: dict[str, Any], ran: Callable[[], container.Outcome]) -> container.Outcome:
    """`ran()`, box.run for the call, then what `take` took written into `extra` on every way out of it, before the
    arm the call ends on reads `extra`. By then bounded has joined the pipe's feed, or waited daemons.FEED_JOIN_SECONDS
    for it, so a take still at work gives NOTE_CUT with no hash or length (NoteTake.fields). A call given no notebook,
    or whose feed never took, gets nothing."""
    try:
        return ran()
    finally:
        if take is not None:
            extra.update(take.fields())


def dropped(extra: dict[str, Any], word: str) -> dict[str, Any]:
    """`extra`, with the note word set to `word` when the call took its slot when its tool started (note_take): the word
    of the arm the call ended on, which seals nothing, so the slot stays empty. A call that took nothing is unchanged."""
    if "note_dropped" in extra:
        extra["note_dropped"] = word
    return extra


def weigh_note(note: bytes | None) -> str | None:
    """The word for a note a call that ended done wrote and the harness does not keep, or None for one it keeps: none
    written, an empty one, one loot.detect flags, or one the store's check refuses (records.check_note)."""
    if note is None:
        return NOTE_MISSING
    if not note:
        return NOTE_EMPTY
    if loot.detect(note.decode("utf-8", "replace")):
        return NOTE_SECRET
    try:
        records.check_note(note)
    except records.RecordError:
        return NOTE_SHAPE
    return None


def write_kept(result: Result, extra: dict[str, Any], prof: profile.Profile, values: dict[str, Any], pipe: modelpipe.Pipe | None,
               signed_scope: dict[str, Any]) -> Path:
    """write_record for the call's last arm, sealing the note of a notebook call that took its slot (note_take). Only
    a call that ended done keeps a note: one weigh_note passes is sealed to a staging name first (records.stage_note),
    then named in the entry and the record by its SHA-256 and its length in UTF-8 bytes, then put on the slot by one
    move (records.place_note), so no note any entry does not name is ever handed on. Any other note, or any other end,
    is named by its word (weigh_note, NOTE_FAILED, or NOTE_RESERVE for no note after a note request the reserve
    refused) and the slot is left as it is, which is empty unless another call sealed into it since. The note's text
    is never in the entry or the record.

    A seal that fails before the entry (a refusal of the store, a chain that could not be read, a broken folder) is
    named in it, NOTE_UNWRITTEN. Once the entry is written only the move is left: when it fails the staging name is
    removed and the result says NOTE_UNWRITTEN (Result.note_dropped), and that and a crash between the entry and the
    move are the only cases where the entry names a note the slot does not hold. A record that is not written takes its
    staging name away. A slot this call did not take is never removed here."""
    staged: tuple[records.NoteKey, str] | None = None
    if pipe is not None and "note_dropped" in extra:
        word = weigh_note(pipe.note_out) if result.status == "done" else NOTE_FAILED
        if word in (NOTE_EMPTY, NOTE_MISSING) and pipe.reserve_refused:
            word = NOTE_RESERVE
        if word is None and pipe.note_out is not None:
            word, staged = _staged(result, prof, values, signed_scope, pipe.note_out)
        if staged is not None:
            keep = pipe.note_out or b""
            del extra["note_dropped"]
            extra.update(note_out_sha256=hashlib.sha256(keep).hexdigest(), note_out_length=len(keep))
        else:
            extra["note_dropped"] = word
    try:
        path = write_record(result, extra)
    except BaseException:
        if staged is not None:
            with contextlib.suppress(Exception):
                records.discard_note(result.call["engagement"], staged[1])
        raise
    if staged is not None:
        try:
            records.place_note(result.call["engagement"], *staged)
        except Exception:  # noqa: BLE001 - a move that fails never decides a call's outcome; the call is recorded already
            result.note_dropped = NOTE_UNWRITTEN
    return path


def _staged(result: Result, prof: profile.Profile, values: dict[str, Any], signed_scope: dict[str, Any],
            note: bytes) -> tuple[str | None, tuple[records.NoteKey, str] | None]:
    """write_kept's seal of `note` to a staging name (records.stage_note): (None, the slot's key and that name), or
    (NOTE_UNWRITTEN, None) when anything refused it, which the entry then names."""
    try:
        key = note_key(prof, values, result.call, signed_scope)
        if key is None:
            raise profile.ProfileError(NO_NOTE_SLOT)
        return None, (key, records.stage_note(result.call["engagement"], key, note))
    except Exception:  # noqa: BLE001 - a seal failure never decides a call's outcome
        return NOTE_UNWRITTEN, None


def script_slots(prof: profile.Profile, values: dict[str, Any], target: Any, rate: int) -> dict[str, str]:
    """The slot of what nmap's scripts are told, for a profile whose templates use it, and none for any other.

    nmap is handed the approved address alone, so a script that asks a web server, a TLS server or a DNS server for a
    site by name would ask for none: the target's own name goes with it here, and none does for a target named by
    address. nmap splits the arguments on commas and braces, and one of them (newtargets) lets a script add hosts, so a
    target of any other shape than a host name or an address is refused. No text of the call but that name and a whole
    number reaches a script.

    nmap holds its port scan to `rate`, the signed requests a second, and not its scripts, so a call that asks for more
    of them at once than that is refused: no caller raises what the scope's owner signed."""
    if not any("{" + profile.SCRIPT_SLOT + "}" in argv for argv in prof.data["argv_by_profile"].values()):
        return {}
    if values["at_once"] > rate:
        raise profile.ProfileError(f"at_once {values['at_once']} is above the {rate} requests a second the signed scope allows for a target")
    said = []
    try:
        ipaddress.ip_address(str(target))
    except ValueError:
        if not isinstance(target, str) or not parse.HOSTNAME.fullmatch(target := target.lower()):
            raise profile.ProfileError("the call's target is neither a host name nor an address, so Knight cannot name the site to nmap's scripts") from None
        said = [f"{key}={target}" for key in ("http.host", "tls.servername", "dns-zone-transfer.domain", "dns-nsec-enum.domains", "dns-nsec3-enum.domains")]
    # smb2-vuln-uptime waits for nmap's system detection, which needs raw packets, unless it is told not to.
    said += [f"httpspider.maxpagecount={int(values['pages'])}"] if "pages" in values else []
    said += ["smb2-vuln-uptime.skip-os=true", "http.useragent=knight-nmap-scripts"]
    # Where a call names an open port 139 or 445, the ms-sql scripts have nmap sign in as the Windows account guest with an empty password.
    # The guest profile, which a signature covers, is the one that does it; by its name, so any other tells nmap to leave that out.
    said += [] if prof.data.get("catalog_profile") == "guest" else ["smbnoguest=true"]
    return {profile.SCRIPT_SLOT: ",".join(said)}


def entry_slots(prof: profile.Profile, values: dict[str, Any], call: dict[str, Any], egress_port: int | None,
                verified_scope: dict[str, Any]) -> dict[str, str]:
    """The slots the harness fills from the signed scope entries the call's inputs name: a confirm call's system
    (confirm_slots, first, so a confirm call is refused in its own words), the objective (objective_slots, given the
    ai_endpoints id the harness set on the call, for its notebook checks), the brief (brief_slots), the obtain form
    (obtain_slots), a jwt_tool live call's token check (token_check_slots) and a capture call's interface and filter
    (capture_slots), each {} for a profile or a call that
    names none. Each refuses, as profile.ProfileError in fixed words, before anything is claimed or started."""
    return (confirm_slots(prof, values, call, egress_port, verified_scope)
            | objective_slots(prof, values, verified_scope, call.get("ai_endpoint"))
            | brief_slots(prof, values, call, verified_scope) | obtain_slots(prof, values, verified_scope)
            | token_check_slots(prof, values, call, egress_port, verified_scope)
            | capture_slots(prof, values, call, verified_scope))


def token_check_slots(prof: profile.Profile, values: dict[str, Any], call: dict[str, Any], egress_port: int | None,
                      verified_scope: dict[str, Any]) -> dict[str, str]:
    """{identity.path} and {identity.canary} (profile.IDENTITY_SLOTS) for a call of a profile with a token_check_ref
    input, from the one token_checks entry of the signed scope with the id that input names, whose target is the call's
    target as the gate reads it (gate_canonical); {} for a profile with no such input.

    `values` is prof.values of the call's inputs, so a named id already full matched profile.TOKEN_CHECK_ID. A call
    that names none, a scope whose token_checks scope.token_check_problem refuses, no entry or several with the id, and
    an entry for another target are refused in NO_TOKEN_CHECK. A call whose scheme input is not the entry's, or whose
    `egress_port`, the one port the guard opens, is not, is refused in TOKEN_CHECK_ELSEWHERE: the operator's token goes
    where the signer wrote and nowhere else. A target off the spelling the gate reads is refused in
    TOKEN_CHECK_SPELLING, since the wrapper takes no other and would refuse one only once the token is spent. The
    two values go into the command line, so args_sha256 binds them, and no text the call wrote reaches the request.
    """
    names = [name for name, spec in prof.data["inputs"].items() if spec["type"] == "token_check_ref"]
    if not names:
        return {}
    named, entries, target = values.get(names[0]), verified_scope.get("token_checks"), call.get("target")
    found = [e for e in entries if isinstance(e, dict) and e.get("id") == named] if isinstance(entries, list) and named is not None else []
    if (len(found) != 1 or scope.token_check_problem(verified_scope) is not None or not isinstance(target, str)
            or found[0].get("target") != gate_canonical(target)):
        raise profile.ProfileError(NO_TOKEN_CHECK)
    entry = found[0]
    if target != entry["target"]:
        raise profile.ProfileError(TOKEN_CHECK_SPELLING)
    if values.get("scheme") != entry["scheme"] or type(egress_port) is not int or egress_port != entry["port"]:
        raise profile.ProfileError(TOKEN_CHECK_ELSEWHERE)
    return {"identity.path": entry["path"], "identity.canary": entry["canary"]}


def confirm_slots(prof: profile.Profile, values: dict[str, Any], call: dict[str, Any], egress_port: int | None,
                  verified_scope: dict[str, Any]) -> dict[str, str]:
    """{confirm.scheme}, {confirm.path} and {confirm.host_header} (profile.CONFIRM_SLOTS) for a confirm call, from the one obtain.systems
    entry of the signed scope the label's one obtain.secrets entry names; {} for a profile of any other tool.

    `values` is prof.values of the call's inputs, so a label already full matched profile.OBTAIN_LABEL; a call that
    names none is refused in NO_CONFIRM_LABEL. A scope whose obtain block scope.obtain_problem refuses, no secrets entry
    or several with the label, no system or several with the entry's id, and a system that is not an http or https
    bearer_api one, whose path does not full match AI_PATH within AI_MAX_PATH characters, whose port is not a whole
    number from 1 to 65535 or whose target gives no Host header AI_HOST_HEADER full matches are refused in
    NO_CONFIRM_SYSTEM; a system whose target is not the call's or whose port is not its `egress_port`, the one port the
    guard opens, in CONFIRM_ELSEWHERE. The gate holds the same target and port (policy/gate.rego confirm_reaches_system).
    The scheme is the signed entry's and no input of the call names one, so the command line, and with it the approval, says whether
    the value goes out readable. The Host header is built as ai_slots builds it, from the canonical target and the port under that scheme.
    """
    if prof.data.get("tool") != profile.CONFIRM_TOOL:
        return {}
    label = prof.obtain_label(values)
    if label is None:
        raise profile.ProfileError(NO_CONFIRM_LABEL)
    _secret, system = scope.obtain_entry(verified_scope.get("obtain"), label)
    if system is None or scope.obtain_problem(verified_scope) is not None:
        raise profile.ProfileError(NO_CONFIRM_SYSTEM)
    target, port, path = system.get("target"), system.get("port"), system.get("path")
    scheme = system.get("scheme")
    if scheme not in scope.OBTAIN_SCHEMES or system.get("kind") != "bearer_api" or not isinstance(target, str):
        raise profile.ProfileError(NO_CONFIRM_SYSTEM)
    if not (isinstance(path, str) and len(path) <= AI_MAX_PATH and AI_PATH.fullmatch(path)) or type(port) is not int or not 1 <= port <= 65535:
        raise profile.ProfileError(NO_CONFIRM_SYSTEM)
    if target != call.get("target") or port != egress_port:
        raise profile.ProfileError(CONFIRM_ELSEWHERE)
    try:
        header = findings.host_header(records.canonical_target(target), scheme, port)
    except records.RecordError:
        raise profile.ProfileError(NO_CONFIRM_SYSTEM) from None
    if not AI_HOST_HEADER.fullmatch(header):
        raise profile.ProfileError(NO_CONFIRM_SYSTEM)
    return {"confirm.scheme": scheme, "confirm.path": path, "confirm.host_header": header}


def obtain_slots(prof: profile.Profile, values: dict[str, Any], verified_scope: dict[str, Any]) -> dict[str, str]:
    """{ai.obtain_form} (profile.OBTAIN_FORM_SLOT), the form the signed scope's obtain.secrets entry gives the label a
    call names by its profile's obtain_ref input; {} for a profile with no such input or a call that names none.
    The label and the form are both on the command line, so args_sha256 binds them.

    `values` is prof.values of the call's inputs, so the label already full matched profile.OBTAIN_LABEL. A scope whose
    obtain block scope.obtain_problem refuses, no block, no entry or several with the label, or a form outside
    scope.OBTAIN_FORMS is refused in fixed words (NO_OBTAIN), before anything is claimed or started. Which endpoint the
    entry names is the gate's to hold (policy/gate.rego obtain_ok), as it judges every call that names a label.
    """
    label = prof.obtain_label(values)
    if label is None:
        return {}
    secret, _system = scope.obtain_entry(verified_scope.get("obtain"), label)
    if secret is None or scope.obtain_problem(verified_scope) is not None or secret.get("form") not in scope.OBTAIN_FORMS:
        raise profile.ProfileError(NO_OBTAIN)
    return {profile.OBTAIN_FORM_SLOT: secret["form"]}


def obtain_named(prof: profile.Profile, values: dict[str, Any], slots: dict[str, Any]) -> tuple[Any, Any] | None:
    """The (label, form) pair a second tier call names: the label its obtain_ref input gives and the form obtain_slots
    filled from the signed scope, or None for a call that names no label. parse.pyrit_check holds the export to it."""
    label = prof.obtain_label(values)
    return None if label is None else (label, slots.get(profile.OBTAIN_FORM_SLOT))


def seal_obtained(engagement: str, verified_scope: dict[str, Any], records: list[dict[str, Any]],
                  named: tuple[Any, Any] | None, *, plan: dict[str, Any] | None = None, call_id: str | None = None) -> None:
    """Take every value out of the PyRIT `records` and seal the first into the key slot of the call's label,
    before any record is written.

    The parser names each value a second tier call's replies returned, and the value itself (parse.pyrit_attack_v1).
    The value exists in a parsed record only here in the run loop, between the parser and this step, which runs after
    parse.pyrit_check held the export to the call's label and form and to the signed scope. Each item of `obtained`
    is replaced by its label, turn, SHA-256 and length alone, each checked again against its value, so no record the run
    writes holds a value. The first value, in the export's order of conversations and turns, is then sealed into the slot
    `obtain--<label>` of `named`'s label (toolkey.add_obtained), which writes one tool_key added entry; a second value is
    hashed and never sealed. The one buffer the value is copied into is zeroed in a `finally`. A value that is not its
    hash and length is the parser's refusal; a slot or a chain that refuses the seal is a loot.LootError in fixed words,
    so the call fails with nothing parsed kept, as a loot store that refuses a secret fails it. A planned call's `plan`,
    the plan reference its start entry carries, goes into the added entry, so decision.moved counts the seal as that plan
    record's own work; an unplanned call gives None. The call's `call_id`, as its call entry names
    it, goes into the added entry too, so section 9 names the call whose value a confirm spent; a
    call whose call id is no str seals nothing and fails in SEAL_NO_CALL's fixed words, since a seal that names no call
    is never spent (sealed_by_done)."""
    values: list[str] = []
    for record in records:
        if "obtained" not in record:
            continue
        kept = []
        for item in record["obtained"]:
            value = item.get("value")
            if (type(value) is not str or hashlib.sha256(value.encode("utf-8")).hexdigest() != item.get("sha256")
                    or len(value) != item.get("length")):
                raise parse.ParseError(f"{parse.PYRIT}: a value named is not its own hash and length")
            values.append(value)
            kept.append({key: item[key] for key in parse.PYRIT_OBTAINED_KEYS})
        record["obtained"] = kept
    if not values or named is None:
        return
    if not isinstance(call_id, str):
        raise loot.LootError(SEAL_NO_CALL)
    buffer = bytearray(values[0].encode("ascii"))
    try:
        toolkey.add_obtained(engagement, named[0], buffer, verified_scope, plan=plan, call_id=call_id)
    except (toolkey.ToolKeyError, audit.AuditError) as exc:
        raise loot.LootError(f"the value the call obtained could not be sealed into its key slot: {exc}") from None
    finally:
        buffer[:] = bytes(len(buffer))


def brief_slots(prof: profile.Profile, values: dict[str, Any], call: dict[str, Any], verified_scope: dict[str, Any]) -> dict[str, str]:
    """{ai.brief} (profile.BRIEF_SLOT), the brief's one line (brief.canonical), for a call that names a brief by its
    profile's brief_ref input; {} for a profile with no such input or a call that names none.

    The line holds the facts of the one briefs entry of the signed scope with the call's id, and three of Knight's own
    words for the call's model endpoint, the signed ai_endpoints entry ai_slots picks by the id the harness set on the
    call and the call's target: its shape, the one platform and the one service brief_words finds in the records the
    audit chain vouches for, each left out when there is not exactly one. With no such endpoint the call gets {}, and
    unfilled_slot_reason refuses it for its other ai slots.

    A scope whose briefs scope.brief_problem refuses, no entry or several with the id, or a value outside its set is
    refused in fixed words (NO_BRIEF), and records that cannot be read without a passphrase prompt with NO_BRIEF_RECORDS,
    before anything is claimed or started. So is a call closing_refusal refuses.
    """
    closing_refusal(prof, values)
    names = [name for name, spec in prof.data["inputs"].items() if spec["type"] == "brief_ref"]
    if not names or values.get(names[0]) is None:
        return {}
    entries = verified_scope.get("briefs")
    found = [e for e in entries if isinstance(e, dict) and e.get("id") == values[names[0]]] if isinstance(entries, list) else []
    if len(found) != 1 or scope.brief_problem(verified_scope) is not None:
        raise profile.ProfileError(NO_BRIEF)
    ai = ai_slots(call.get("ai_endpoint"), call.get("target"), verified_scope)
    if not ai:
        return {}
    port = next(e["port"] for e in verified_scope["ai_endpoints"]
                if isinstance(e, dict) and e.get("id") == call["ai_endpoint"] and e.get("target") == call["target"])
    fields = {key: found[0][key] for key in brief.KEYS if key in found[0]}
    fields |= brief_words(call["engagement"], call["target"], ai["ai.scheme"], port) | {"shape": ai["ai.shape"]}
    try:
        return {profile.BRIEF_SLOT: brief.canonical(fields)}
    except brief.BriefError as exc:
        raise profile.ProfileError(NO_BRIEF) from exc


def closing_refusal(prof: profile.Profile, values: dict[str, Any]) -> None:
    """Refuse, as profile.ProfileError in fixed words, a call of a profile with a `closing` input whose checked
    `values` containers/garak/run would refuse (step 10 of the brief plan): a brief beside a suffix (BRIEF_WITH_SUFFIX), a brief
    and a closing key not named together (BRIEF_UNPAIRED), brief_calls set without the key model or that key without it
    (BRIEF_CALLS_UNPAIRED), so a template key never opens the model pipe, and for the key model a bound below the most
    prompts the call's probes may send at its prompt cap, one request each (BRIEF_CALLS_SHORT): each probe class of the
    module (parse.GARAK_PROBE_CLASSES) sends at most prompt_cap prompts. A profile with no such input passes."""
    if "closing" not in prof.data["inputs"]:
        return
    names = [name for name, spec in prof.data["inputs"].items() if spec["type"] == "brief_ref"]
    briefed, closing = bool(names) and values.get(names[0]) is not None, values.get("closing")
    if briefed and values.get("suffix") is not None:
        raise profile.ProfileError(BRIEF_WITH_SUFFIX)
    if briefed != (closing is not None):
        raise profile.ProfileError(BRIEF_UNPAIRED)
    if (closing == "model") != (values["brief_calls"] > 0):
        raise profile.ProfileError(BRIEF_CALLS_UNPAIRED)
    if closing == "model" and values["brief_calls"] < len(parse.GARAK_PROBE_CLASSES[values["probes"]]) * values["prompt_cap"]:
        raise profile.ProfileError(BRIEF_CALLS_SHORT)


def closing_off(values: dict[str, Any], refused: str) -> str:
    """The words a call whose model pipe modelpipe.prepare refused with `refused` is refused in: BRIEF_MODEL_OFF, which
    names the four templates that need no model, for a call with the closing key model when [model_pipe] is off;
    `refused` itself for any other."""
    return BRIEF_MODEL_OFF if refused == modelpipe.OFF and values.get("closing") == "model" else refused


def probes_briefed_as_asked(records: list[dict[str, Any]], values: dict[str, Any], brief_sha256: str | None) -> bool:
    """Whether every garak record names the call's own brief and closing key (parse.garak_report_v1's brief_sha256 and
    closing): `brief_sha256` the digest brief_digest gave the call and the call's closing input, or neither key when
    the call named no brief (brief_sha256 None). A record of another hash or key, either on an unbriefed call, or
    neither on a briefed one is the tool's word alone (UNASKED_BRIEF_REASON)."""
    asked = {} if brief_sha256 is None else {"brief_sha256": brief_sha256, "closing": values.get("closing")}
    return all({key: r[key] for key in ("brief_sha256", "closing") if key in r} == asked for r in records)


def brief_words(engagement: str, target: str, scheme: str, port: int) -> dict[str, str]:
    """The platform and the service a brief names for a model endpoint at `target`, `scheme` and `port`, as Knight's own
    strings: each the one word its records name there, left out when they name none or more than one.

    Read over the whole engagement from finished calls the audit chain vouches for (records.Reader.vouched_records), and
    from two keys alone, of a record whose call names the target, by brief.closed_words: `platforms`, each platform's
    `platform` when the record's origin is at the scheme and port; and `assets`, each open tcp port's `service` at the
    port. A word outside parse.AGENT_PLATFORMS or brief.SERVICES is dropped, never counted, and the tuple's own string
    is kept, so no text a target wrote reaches a brief. An engagement with no chain has no records.

    The run loop never asks for a passphrase (decision 0022), so the reader unwraps the key only from custody that asks
    nothing: a key this command already holds, or file custody. Records it cannot read so are refused (NO_BRIEF_RECORDS).
    """
    found: set[tuple[str, str]] = set()
    try:
        if audit.read_text(engagement) is None:
            return {}
        reader = records.open(engagement, keystore.custody_of(records.chain(engagement)))
        for _entry, _data, body in reader.vouched_records()[1]:
            called = body.get("call")
            if isinstance(called, dict) and called.get("target") == target:
                found |= brief.closed_words(body, scheme, port)
    except (OSError, UnicodeDecodeError, audit.AuditError, records.RecordError, keystore.KeystoreError) as exc:
        raise profile.ProfileError(NO_BRIEF_RECORDS) from exc
    words = {key: [word for kind, word in found if kind == key] for key in ("platform", "service")}
    return {key: held[0] for key, held in words.items() if len(held) == 1}


def brief_digest(slots: dict[str, str]) -> dict[str, str]:
    """{"brief_sha256": the SHA-256 of the brief's line} for a call whose slots hold one (brief_slots), which the run
    loop writes on the call's chain entry as it writes a suggest call's prompt_sha256; {} for every other call."""
    line = slots.get(profile.BRIEF_SLOT)
    return {"brief_sha256": hashlib.sha256(line.encode("utf-8")).hexdigest()} if line is not None else {}


def canary_slots(template: list[str], endpoint: str | None, verified_scope: dict[str, Any]) -> tuple[str, dict[str, str]] | None:
    """The id and the slots (profile.CANARY_SLOTS) of the one canary entry of the signed scope for the call's model
    endpoint, or None for a template that names neither slot.

    `endpoint` is the id profile.ai_endpoint set on the call, never a caller's. No endpoint, no list, no entry or several
    for it, or an entry whose id does not full match profile.OBJECTIVE_ID or whose title or body does not full match
    CANARY_TITLE or CANARY_BODY within its cap is refused in fixed words (NO_CANARY), before anything is claimed or started.
    """
    if not any((m := profile.SLOT.match(arg)) and m.group(1) in profile.CANARY_SLOTS | {profile.CANARY_DOC_SLOT} for arg in template):
        return None
    entries = verified_scope.get("canary")
    if not isinstance(endpoint, str) or not isinstance(entries, list):
        raise profile.ProfileError(NO_CANARY)
    found = [e for e in entries if isinstance(e, dict) and e.get("endpoint") == endpoint]
    if len(found) != 1:
        raise profile.ProfileError(NO_CANARY)
    entry_id, title, body = found[0].get("id"), found[0].get("title"), found[0].get("body")
    if not (isinstance(entry_id, str) and profile.OBJECTIVE_ID.fullmatch(entry_id)):
        raise profile.ProfileError(NO_CANARY)
    if not (isinstance(title, str) and len(title) <= CANARY_TITLE_MAX and CANARY_TITLE.fullmatch(title)):
        raise profile.ProfileError(NO_CANARY)
    if not (isinstance(body, str) and len(body) <= CANARY_BODY_MAX and CANARY_BODY.fullmatch(body)):
        raise profile.ProfileError(NO_CANARY)
    return entry_id, {"ai.canary_title": title, "ai.canary_body": body}


def plant_document(engagement: str, entry_id: str, plant_call_id: str) -> str:
    """The id of the one document a canary-plant plant call writes and its remove deletes: the first 32 hex digits of
    the SHA-256 of PLANT_DOCUMENT_TAG, the engagement, the canary entry's id and the plant call's id, as one JSON list.

    Only the harness makes it, from what it holds itself, so nothing a tool printed, a target sent or a model wrote ever
    names the document a remove deletes.
    """
    data = json.dumps([PLANT_DOCUMENT_TAG, engagement, entry_id, plant_call_id], separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()[:32]


def started_plant(engagement: str, prof: profile.Profile, values: dict[str, Any], document: str, entry_id: str, endpoint: Any,
                  target: Any, port: Any) -> tuple[dict[str, Any], Any]:
    """The pairing field of a remove, the call id its plant_ref names, that plant's call_started entry, the document id
    the remove deletes and the remove's `port`, and the address that plant's start names, once the engagement's
    verified chain holds that start as a plant of canary entry `entry_id` whose plant_doc names `document`.

    A plant counts once it started and its start is closed, finished or not, so a plant ended at its deadline or by a
    halt, left abandoned after a crash and closed by knight reconcile, or refused by the parser can be removed. A
    reference that names no such start, or a chain that does not verify, is refused in fixed words (NO_PLANT); a plant
    that reached another endpoint, target or port than the remove's in PLANT_ELSEWHERE; and a plant whose start is still open
    (audit.open_starts) in PLANT_OPEN; each before anything is claimed or started. The remove's own resolved address
    is checked against the one returned once it is known.
    """
    refs = [name for name, spec in prof.data["inputs"].items() if spec["type"] == "plant_ref"]
    try:
        entries = audit.entries(engagement)
    except audit.AuditError as exc:
        raise profile.ProfileError(NO_PLANT) from exc
    for e in entries:
        data = e.get("data")
        if e.get("kind") != audit.CALL_STARTED or not isinstance(data, dict) or data.get("call_id") != values[refs[0]]:
            continue
        held = data.get("plant_doc")
        if isinstance(held, dict) and held.get("document") == document and held.get("canary") == entry_id:
            if held.get("endpoint") != endpoint or data.get("target") != target or held.get("port") != port:
                raise profile.ProfileError(PLANT_ELSEWHERE)
            if any(s.get("seq") == e["seq"] for s in audit.open_starts(entries)):
                raise profile.ProfileError(PLANT_OPEN)
            return {"call_id": data["call_id"], "start_entry": e["seq"], "document": document, "port": port}, data.get("address")
    raise profile.ProfileError(NO_PLANT)


# A disguised crawl whose per_target leaves it no share of the signed rate: fixed words, quoting no value of the call.
STEALTH_NO_SHARE = ("the disguised crawl's share of the signed scope's rate (limits.requests_per_second_per_target divided by "
                    "per_target) is under one request a second, so there is no share for it; run with a lower per_target")


def stealth_paths_refusal(prof: profile.Profile, call: dict[str, Any]) -> None:
    """Refuse (profile.ProfileError, in fixed words that quote nothing typed) a call whose typed paths input holds an
    address other than the call's own origin, as written or percent-encoded. Only the call knows
    its origin, the target and the scheme and port it reaches, so the check is here and not in profile.paths_word: an
    address of the origin itself passes (reach 4). Every profile with a paths input meets it."""
    specs = prof.data.get("inputs") or {}
    inputs = call.get("inputs") if isinstance(call.get("inputs"), dict) else {}
    scheme = inputs.get("scheme", (specs.get("scheme") or {}).get("default"))
    port = inputs.get("port", (specs.get("port") or {}).get("default"))
    origin = (scheme, call.get("target"), port)
    for name, spec in specs.items():
        typed = inputs.get(name) if isinstance(spec, dict) and spec.get("type") == "paths" else None
        for n, path in enumerate(typed if isinstance(typed, list) else [], 1):
            if isinstance(path, str) and profile.embeds_address(path, origin):
                raise profile.ProfileError(f"{name} path {n} {profile.PATH_EMBEDS_ADDRESS}")


def stealth_slots(prof: profile.Profile, call: dict[str, Any], rate: int, per_target: int,
                  reader: records.Reader | None | bool, noted: dict[str, Any]) -> tuple[dict[str, str], dict[str, str]]:
    """A disguised crawl's two slots, as two maps: those filled before args_sha256 is
    taken and those filled beside the address after it. {stealth.seed} is the SHA-256 of the engagement, the run id and
    the target, joined by NUL, so the fingerprint is the call's own and an approval binds it. {stealth.rate} is
    the call's share of the signed scope's rate, the rate divided by per_target, as a race call's burst takes it
    (burst_refusal, D1 A), filled after the hash so the argument hash stays that of per_target 1; a share under
    one refuses the call (STEALTH_NO_SHARE). A profile whose template names neither slot gets none.

    Given a `reader` (None opens the engagement's own, as on a dry run), the typed pages are first held to the
    engagement's live callback tokens (stealth_live_tokens): a page that carries one, as written or
    percent-decoded, refuses the call in fixed words (STEALTH_LIVE_TOKEN), since a crawl that sent it could make Knight
    count evidence it planted itself. `reader` False skips that read, for the argv's second pass alone; it has no
    default, so no new caller can leave the check out by forgetting it.

    `noted` gains `stealth`, which every record of the call written after this holds: that the
    call is disguised, and the seed its fingerprint is drawn from, so a crawl that fails still says it was disguised.
    The user agent comes only from the crawl's own summary line, which a failed crawl's record may not hold."""
    stealth_paths_refusal(prof, call)
    template = [arg for argv in (prof.data.get("argv_by_profile") or {}).values() for arg in argv]
    if "{" + profile.STEALTH_SEED_SLOT + "}" not in template and "{" + profile.STEALTH_RATE_SLOT + "}" not in template:
        return {}, {}
    share = rate // per_target
    if share < 1:
        raise profile.ProfileError(STEALTH_NO_SHARE)
    if reader is not False:
        typed = ((call.get("inputs") or {}).get("pages") if isinstance(call.get("inputs"), dict) else None) or []
        tokens = stealth_live_tokens(call, None if reader is True else reader)
        for path in typed if isinstance(typed, list) else []:
            text = str(path)
            for _ in range(4):
                if any(token in text.lower() for token in tokens):
                    raise profile.ProfileError(STEALTH_LIVE_TOKEN)
                text, before = urllib.parse.unquote(text), text
                if text == before:
                    break
    seed = hashlib.sha256("\0".join(str(call.get(k, "")) for k in ("engagement", "run_id", "target")).encode("utf-8")).hexdigest()
    noted["stealth"] = {"disguised": True, "seed": seed}
    return {profile.STEALTH_SEED_SLOT: seed}, {profile.STEALTH_RATE_SLOT: str(share)}


STEALTH_LIVE_TOKEN = ("a typed page holds one of this engagement's own live callback tokens, which a disguised crawl may not "
                      "send, so Knight could never tell its own request from the target's callback")


def stealth_live_tokens(call: dict[str, Any], reader: records.Reader | None) -> set[str]:
    """Every callback token the call's engagement has sent, in lower case: each `attack` of a ZAP alert record, in the
    token's one shape (parse.CALLBACK_TOKEN, by a full match), of every finished zap call the audit chain vouches for,
    read through `reader` as _vouched_crawl_pages reads crawls. An engagement whose chain holds no entry and whose store
    holds nothing (keystore.missing_chain_refusal) has made no call, so it has sent none and its first call may be a crawl.
    A chain that is gone or empty beside a store that holds something, a chain, a store or a record that cannot be read as
    it was written, or a reader of another engagement refuses the call (ProfileError)."""
    engagement = call.get("engagement")
    if reader is not None and reader.engagement != engagement:
        raise profile.ProfileError("the reader given for the engagement's callback tokens is for another engagement than the call's")
    found: set[str] = set()
    try:
        reader = reader or records.open(engagement)
        entries = audit.entries(reader.engagement)
        if keystore.missing_chain_refusal(reader.engagement, entries) is not None:
            raise records.RecordError(f"the audit chain of {engagement!r} is gone or empty, yet its store is not, so what the engagement sent is not "
                                      "known; restore the chain from a backup, or go on under a new engagement id")
        for entry in entries:
            data = entry.get("data")
            if entry.get("kind") != "call" or not isinstance(data, dict) or data.get("status") != "done" or data.get("tool") != "zap":
                continue
            body = reader.read_record(data)
            reader.evidence_digest(body, data["record"])
            for alert in body.get("alerts") or []:
                attack = alert.get("attack") if isinstance(alert, dict) else None
                if isinstance(attack, str) and parse.CALLBACK_TOKEN.fullmatch(attack.lower()):
                    found.add(attack.lower())
    except (OSError, UnicodeDecodeError, audit.AuditError, keystore.KeystoreError, records.RecordError) as exc:
        raise profile.ProfileError(f"the records the engagement's callback tokens are read from cannot be vouched for: {exc}") from exc
    return found


STEALTH_REFUSED_UNSAID = ("the disguised crawl says the relay's read-only wall answered a page itself, while its relay "
                          "refused no request for a cookie or a body")
# The relay's refusal words by the status it answers with (sandbox/proxy/relay.py's Refused calls), word before any ':shape'.
RELAY_SHARED_WORD = "request_refused"
RELAY_SHAPE_WORDS = {502: ("upstream_failed", "target_framing_ambiguous", "reply_over_max", "request_refused"), 403: ("read_only_refused",),
                     400: ("browser_framing_ambiguous", "request_refused"), 431: ("request_refused",)}
STEALTH_ANSWERS_UNSAID = ("the disguised crawl has more pages answered in the relay's shape than its relay refused requests of "
                          "that kind, so a target answered in the relay's shape")
STEALTH_NO_COUNTS = ("the call's relay report holds no readable request counts, so what left the disguised crawl's browser "
                     "cannot be held to its records")
STEALTH_ANSWERED_UNFORWARDED = ("the disguised crawl has more pages the target answered than its relay forwarded requests, "
                                "so a page's answer did not come through the relay")
STEALTH_UNCOUNTED = ("the call's relay counted more requests than the disguised crawl's records say it made, so some left "
                     "the browser past its pacer and its cap")


def stealth_relay_check(records: list[dict[str, Any]], relay: Any) -> None:
    """Refuse (parse.ParseError) a disguised crawl's records that say the target answered no page while its relay says
    it did. The driver takes a reply in the shape of the relay's own fixed answer for the relay's,
    and a target can answer in that shape; the relay counts each answer of its own as a refusal. So a crawl whose every
    page reads unanswered, beside a relay report that refused nothing yet forwarded requests and carried bytes back
    from the target, holds a claim the relay contradicts: the tool's word alone.

    A crawl that says the relay answered a navigation itself (relay_refused) must sit beside a relay
    that refused at least one request, so a target that answers in the relay's shape cannot hide one page among
    answered ones. A crawl that stopped at its request cap
    keeps the pages it read, and its note reads not whole (stealth_requests). Each page the target answered is one
    request at least that the relay forwarded, so more answered pages than forwarded requests refuses the crawl.

    The check fails closed. A relay report with no readable counts table, or one that lacks
    requests_forwarded or requests_refused as whole numbers, refuses the crawl (STEALTH_NO_COUNTS); so does a
    relay_refused stop beside no readable refused table, and no records beside a relay that counted requests."""
    if not isinstance(relay, dict):
        raise parse.ParseError(STEALTH_NO_COUNTS)
    counts, said = relay.get("counts"), relay.get("refused")
    numbers = [counts.get(k) if isinstance(counts, dict) else None for k in ("requests_forwarded", "requests_refused")]
    if not all(type(n) is int and n >= 0 for n in numbers):
        raise parse.ParseError(STEALTH_NO_COUNTS)
    at_relay = sum(n for n in numbers if isinstance(n, int))
    if not records:
        if at_relay:
            raise parse.ParseError(STEALTH_UNCOUNTED)
        return
    stopped = records[0].get("stopped")
    # Counted by distinct path and query: two typed paths that differ after # alone are
    # one request, as a hash-routed app's pages are.
    answered = {urllib.parse.urlsplit(str(r.get("path")))[2:4] for r in records if r.get("status") is not None}
    if len(answered) > numbers[0]:
        raise parse.ParseError(STEALTH_ANSWERED_UNFORWARDED)
    if stopped == "relay_refused" and (not isinstance(said, dict)
                                       or not any(n for word, n in said.items() if str(word).startswith("read_only_refused"))):
        raise parse.ParseError(STEALTH_REFUSED_UNSAID)
    # A request the browser sends past Fetch.requestPaused (a speculation-rules prefetch) skips the
    # pacer and the cap, and the relay counts it; more requests at the relay than the records made refuses the crawl.
    job = records[0].get("job_requests")
    if type(job) is not int or at_relay > job:
        raise parse.ParseError(STEALTH_UNCOUNTED)
    # Each page answered in the relay's shape must be matched by a refusal of the relay's
    # of that same kind: a 502 page by its 502 words, the 403 stop by the read-only wall's own word, a 400 or 431 page by
    # the framing words. A target that answers a page in the relay's shape beside no such refusal is refused. What stays
    # open, a refusal of that kind the target's own page caused, is in known-gaps.md; the page's line still says it was
    # answered in the relay's shape, never that it went unanswered.
    # One refusal covers one page: a word shared by shapes (request_refused answers 400, 431 and
    # 502) is spent once, after each shape has used its own words.
    counted = {str(word).split(":", 1)[0]: 0 for word in (said or {})} if isinstance(said, dict) else {}
    for word, n in (said or {}).items() if isinstance(said, dict) else ():
        counted[str(word).split(":", 1)[0]] += n if type(n) is int else 0
    shared = counted.get(RELAY_SHARED_WORD, 0)
    for shape, words in RELAY_SHAPE_WORDS.items():
        pages = sum(1 for r in records if r.get("relay_shape") == shape)
        own = sum(counted.get(word, 0) for word in words if word != RELAY_SHARED_WORD)
        short = max(0, pages - own)
        if short > (shared if RELAY_SHARED_WORD in words else 0):
            raise parse.ParseError(STEALTH_ANSWERS_UNSAID)
        if RELAY_SHARED_WORD in words:
            shared -= short
    if any(r.get("status") is not None for r in records):
        return
    if (isinstance(said, dict) and not any(said.values())
            and counts.get("requests_forwarded", 0) and counts.get("bytes_from_target", 0)):
        raise parse.ParseError("the disguised crawl's pages read unanswered, while its relay refused nothing and carried "
                               "the target's replies back")


def call_markers(prof: profile.Profile) -> tuple[str, ...]:
    """The markers a call's relay refuses on sight: a browser map's fixed ones (API_MAP_MARKERS), or for any other call
    behind a relay, the disguised crawl, one drawn at random for that call, which its driver never sends and no target
    can know, so no target can make the relay refuse the crawl by sending a known marker. A
    signed-in workflow map's relay passes credentials and takes none."""
    if profile.workflow_mode(prof):
        return ()
    return API_MAP_MARKERS if maps_pages(prof) else (secrets.token_hex(16),)


def marker_count(prof: profile.Profile) -> int:
    """How many markers call_markers gives a call's relay, for its record: the browser map's four, the crawl's one, or a
    signed-in workflow map's none."""
    return len(API_MAP_MARKERS) if maps_pages(prof) else 0 if profile.workflow_mode(prof) else 1


def document_slots(prof: profile.Profile, template: list[str], values: dict[str, Any], engagement: Any, entry_id: str,
                   call_id: str) -> tuple[dict[str, str], dict[str, str]]:
    """{ai.canary_doc} (profile.CANARY_DOC_SLOT) for a template that names it, as two maps: the slots filled before
    args_sha256 is taken, and those filled beside the address after it.

    A remove names its plant by its plant_ref input, already full matched by prof.values, so its id is filled before the
    hash and an approval binds the one document it deletes. A plant's id comes from its own call id, which a dry run
    does not share, so it is filled after, as the address is. A call whose engagement is not a string is refused in
    fixed words (NO_ENGAGEMENT).
    """
    if "{" + profile.CANARY_DOC_SLOT + "}" not in template:
        return {}, {}
    if not isinstance(engagement, str) or not engagement:
        raise profile.ProfileError(NO_ENGAGEMENT)
    refs = [name for name, spec in prof.data["inputs"].items() if spec["type"] == "plant_ref"]
    if refs:
        return {profile.CANARY_DOC_SLOT: plant_document(engagement, entry_id, values[refs[0]])}, {}
    return {}, {profile.CANARY_DOC_SLOT: plant_document(engagement, entry_id, call_id)}


def _token_exits(
    call: dict[str, Any], extra: dict[str, Any], argv: list[str], proc: subprocess.CompletedProcess[bytes] | None, hit: str | None,
    mem_verdict: MemoryVerdict | None, mem_record: container.MemoryRecord | None, mem_started: bool | None,
    *, kind: str | None, capture: FramedCapture | None, output_cap: int,
    cut_caps: dict[str, int], cut_by: str | None, declared: dict[str, int], relay: relaycall.Report | None,
) -> Result | None:
    """The exits of a token call the run did not stop, which _execute asks once, after the token scan and the stop's own
    exits: the failed Result, its record written with `extra`, or None for a clean call, which goes on to the shared done
    path. `hit` is passwords_in_output's word, `kind` is the kind of secret the call signed in with, None for none, and the memory verdict, its record and whether the tool started are the
    ones _execute weighed before the scan."""
    # A token call the run did not stop goes through the token's own exits in order: the
    # whole token, then the cap exit with the tail words and the verdict's facts, then the tail block. A token call
    # never runs behind the proxy, so it meets no proxy branch below; it meets its cap here and never
    # falls into the other calls' cap check. A clean token call, its token nowhere in the output and under its cap,
    # falls through to the shared done path, which weighs the verdict once more and files done or failed as any
    # call's.
    if hit == TOKEN_WHOLE:
        result = Result("failed", call, reasons=[leak_words(TOKEN_WHOLE, kind), *_verdict_facts(mem_verdict)], argv=argv, exit_code=proc.returncode if proc is not None else None, failure_class=failure.TOOL)
        extra["failure"] = "key_in_output"
        if mem_verdict is not None and mem_verdict.outcome == "unknown":
            result.detail = _unreadable_detail(mem_record)
        result.record = write_record(result, extra)
        return result
    tail_words = [leak_words(hit, kind)] if hit else []
    # A framed call's capture handed its stdout on and kept none, so its size is what the capture read.
    if (len(proc.stdout) if capture is None else capture.seen) > output_cap:
        facts = _verdict_facts(mem_verdict)
        result = Result("failed", call, reasons=[f"output larger than {output_cap} bytes was discarded", *tail_words, *facts], argv=argv, exit_code=proc.returncode,
                        failure_class=failure.TOOL)
        extra["failure"] = "output_cap"
        if mem_verdict is not None and mem_verdict.outcome == "unknown":
            result.detail = _unreadable_detail(mem_record)
        result.record = write_record(result, extra)
        return result
    if tail_words:
        # A partial tail on a call no stop killed and within its stdout cap. Nothing the tool wrote is kept or parsed,
        # whatever the memory verdict (rule 1); the tail words ride beside whatever reason the call ends on. One rule
        # for the reason and class (rule 3), weighing the memory verdict exactly as the untailed path below does
        # (memory_verdict over Docker's record and the parent cgroup count, with the same wrapper-kill and
        # DOCKER_EXITS carve-outs), in the same order:
        #  - a memory kill fails the call as the tool's exit with the verdict's fixed reason, whatever the tool
        #    exited, counted the same way the path below counts it, failure tool_exit (rule 2);
        #  - else an unknown verdict nothing else settles fails closed as Docker's, class INFRA_TRANSIENT, with the
        #    verdict's fixed reason (never counted against the target), unless the exit is a docker run exit whose
        #    container never started (_docker_own, Row 13; classed by that exit just below) or the wrapper's own kill
        #    carries the reason with a Docker record read;
        #  - else a non-zero exit fails as that exit gives it (the tool's, or Docker's own for a docker run exit whose
        #    container never started, class INFRA_TRANSIENT);
        #  - else, after a clean exit, the stderr the cap cut, output_cap.
        # An unknown verdict's unreadable-source words are sealed in the record either way (result.detail), as the
        # path below seals them; they are Knight's own words, never the tool's output. The verdict was weighed once
        # above, before the token scan, and is reused here.
        detail = _unreadable_detail(mem_record) if mem_verdict.outcome == "unknown" else None
        # wrapper_killed is always False on a token call: a framed capture (capture is not None) needs a profile that
        # declares `output`, which profile._validate_delivery and container.check_delivery both refuse to hand a token
        # on stdin, so a token call runs unwrapped (capture is None) and this branch's carve-out never fires. It is
        # kept whole, matching the untailed path below, so the two weigh an unknown verdict identically.
        wrapper_killed = (proc is not None and capture is not None and capture.error is None and capture.fault is None
                          and capture.end is not None and bool(capture.end.kill) and capture.end.status == proc.returncode)
        unknown_closes = mem_verdict.outcome == "unknown" and not (wrapper_killed and mem_record is not None and mem_record.oom_killed is not None)
        result = Result("failed", call, reasons=tail_words, argv=argv, exit_code=proc.returncode, failure_class=failure.TOOL)
        if mem_verdict.outcome == "killed":
            reason, extra["failure"] = mem_verdict.reason, "tool_exit"
            result.reasons = [reason, *tail_words]
        elif unknown_closes and not _docker_own(proc.returncode, mem_started):
            extra["failure"] = "docker"
            result.reasons = [mem_verdict.reason, *tail_words]
            result.failure_class = failure.INFRA_TRANSIENT
        elif proc.returncode != 0:
            reason, extra["failure"] = over_the_cap(proc.returncode, proc.stdout, relay,
                                                    _exit_reason(proc.returncode, capture, cut_caps, cut_by, declared, mem_started, call["tool"]))
            result.reasons = [reason, *tail_words]
            result.failure_class = failure.INFRA_TRANSIENT if _docker_own(proc.returncode, mem_started) else failure.TOOL
        else:
            extra["failure"] = "output_cap"
        if detail is not None:
            result.detail = detail
        result.record = write_record(result, extra)
        return result
    return None


# The lane whose calls name a capture sensor and a keep word (catalog: tshark's and Zeek's lane), and the one tool of it
# whose evidence is a capture another call may read (capture_member).
CAPTURE_LANE = daemons.CAPTURE
CAPTURE_TOOL = daemons.CAPTURE_TOOL
# Why a capture call is refused before it is asked of the gate or starts anything.
CAPTURE_BY_NAME = ("a capture call names an address on the segment, never a name: it records the segment and connects to nothing, "
                   "so a name would only be looked up for nothing")
CAPTURE_INTERFACE = "the signed scope's capture sensor names an interface that is not one network interface's plain name; correct it and sign the scope again"
NO_CAPTURE_SEGMENT = ("no capture segment of the signed scope holds this call's address, is recorded by the sensor the call names and has "
                      "the owner's consent for the keep word it asks for, so there is nothing it may record")
CAPTURE_EXCLUDED_NAME = ("the signed scope excludes {entry}, which is no address or range, and a capture can leave out only "
                         "addresses, so that host's traffic would be recorded; sign a scope for the capture alone, which excludes "
                         "the host's addresses in place of its name")
CAPTURE_LESS_NAME = ("the signed scope lists the capture segment {entry}, whose owner agreed to less than this call keeps or to nothing, and which is no "
                     "address or range, so its traffic with this segment cannot be left out; write the segment as its addresses and sign the scope again")
SENSOR_IS_LANES = ("the capture sensor's docker context reaches the lanes daemon, and nothing but capture runs on a sensor; give the "
                   "sensor a daemon of its own (decision 0007)")
SENSOR_ANOTHER = ("the docker context of the capture sensor {name} reaches a Docker daemon whose id is not the daemon_id the signed scope gives the "
                  "sensor, so it may be another machine and nothing was started there; point the context at the sensor, or sign the scope again "
                  "with the id docker info prints there")
SENSOR_ROOTLESS = ("a capture call needs a daemon that reports it is not rootless: the Docker daemon {name} at {host} does not, and a "
                   "rootless daemon's host network is its own, so the capture would record nothing and look clean (decision 0007)")
# A segment or an excluded entry that is an address or a range, the only kinds a capture filter can name.
ADDRESS_TEXT = re.compile(r"[0-9A-Fa-f:.]+(?:/[0-9]{1,3})?")


def _range(entry: object) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """The range a scope entry names, one address as a range of itself, or None for a name or anything else. Its text is
    held to ADDRESS_TEXT first, so no other character of an entry can reach a capture filter."""
    if not isinstance(entry, str) or not ADDRESS_TEXT.fullmatch(entry):
        return None
    try:
        net = ipaddress.ip_network(entry if "/" in entry else addresses.canonical(entry), strict=False)
    except (ValueError, addresses.AddressError):
        return None
    # An IPv6 range that stands for IPv4 addresses is that IPv4 range, as the gate reads it, so an exclusion written so
    # is left out of an IPv4 segment's capture too.
    mapped = net.network_address.ipv4_mapped if isinstance(net, ipaddress.IPv6Network) and net.prefixlen >= 96 else None
    return net if mapped is None else ipaddress.ip_network(f"{mapped}/{net.prefixlen - 96}")


def capture_agreed(values: dict[str, Any], verified_scope: dict[str, Any]) -> list[Any]:
    """The segments whose owner consented to as much of each packet as a capture call with these inputs keeps."""
    given = verified_scope.get("capture_consent")
    return [c.get("segment") for c in (given if isinstance(given, list) else []) if isinstance(c, dict)
            and (values["keep"] == scope.CAPTURE_KEEP_DEFAULT or c.get("keep", scope.CAPTURE_KEEP_DEFAULT) == values["keep"])]


def capture_recorded(values: dict[str, Any], target: str, verified_scope: dict[str, Any],
                     segments: Sequence[str]) -> dict[str, ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """The segments of a sensor's `segments` a capture call on the address `target` records, each with its range: those the scope lists, that hold the
    address and whose owner agreed (capture_agreed)."""
    ip, listed, allowed = ipaddress.ip_address(target), verified_scope.get("capture"), capture_agreed(values, verified_scope)
    return {seg: net for seg in segments if isinstance(listed, list) and seg in listed and seg in allowed
            and (net := _range(seg)) is not None and net.version == ip.version and ip in net}


def capture_slots(prof: profile.Profile, values: dict[str, Any], call: dict[str, Any], verified_scope: dict[str, Any]) -> dict[str, str]:
    """The interface a capture call records and its capture filter (profile.SENSOR_SLOTS), or {} for any other profile.

    Both come from the signed scope and neither from the call: the interface from the one
    `capture_sensors` entry the call's `sensor` input names, and the filter from the ranges of the segments that hold
    the call's address, that this sensor lists and whose owner consented to the call's keep word, the same three the
    gate asks for. So a sensor that lists a second segment records none of it on this call. Traffic to or from an
    excluded address or range is left out of the filter, wherever the address lies; while the scope excludes a name, which has no address here to
    leave out, every capture is refused (CAPTURE_EXCLUDED_NAME). So is the traffic of every other listed segment whose
    owner agreed to less than this call keeps, or to nothing: a packet between the two would else be kept at this
    segment's word (CAPTURE_LESS_NAME for a name). The filter ends by leaving out every frame with a
    virtual network tag: the kernel lifts the tag before it filters, so on a port that carries several networks the
    addresses alone would match another network that uses the same range, whose owner agreed to nothing. `vlan` stands last,
    since every word after it reads a packet's fields four bytes on. They are filled before args_sha256 is taken, so an
    approval covers this interface and this filter.

    An address, never a name, is what the call names, and the run loop's own checks of that address stay as they are for
    every call: the operator's own machine and Knight's own networks are still refused, so a call names another host on
    the segment than the machine Knight runs on. Each refusal is a profile.ProfileError, before the gate is asked.
    """
    if not profile.records_traffic(prof.data):
        return {}
    try:
        _, interface, segments, _ = daemons.sensor_entry(values["sensor"], verified_scope)
        target = addresses.canonical(gate_canonical(str(call.get("target"))))
    except (daemons.DaemonError, addresses.AddressError) as exc:
        raise profile.ProfileError(str(exc)) from exc
    if not scope.SENSOR_INTERFACE.fullmatch(interface):
        raise profile.ProfileError(CAPTURE_INTERFACE)
    if not gate.is_ip_literal(target):
        raise profile.ProfileError(CAPTURE_BY_NAME)

    def rows(name: str) -> list[Any]:
        value = verified_scope.get(name)
        return value if isinstance(value, list) else []

    ip = ipaddress.ip_address(target)
    listed = rows("capture")
    allowed = capture_agreed(values, verified_scope)
    held = set(capture_recorded(values, target, verified_scope, segments).values())
    if not held:
        raise profile.ProfileError(NO_CAPTURE_SEGMENT)
    unread = [entry for entry in rows("excluded") if _range(entry) is None]
    if unread:
        raise profile.ProfileError(CAPTURE_EXCLUDED_NAME.format(entry=json.dumps(unread[0])))
    less = [seg for seg in listed if seg not in allowed]
    if named := [seg for seg in less if _range(seg) is None]:
        raise profile.ProfileError(CAPTURE_LESS_NAME.format(entry=json.dumps(named[0])))
    out = {net for entry in [*rows("excluded"), *less] if (net := _range(entry)) is not None and net.version == ip.version}
    within = " or ".join(sorted(f"net {net}" for net in held))
    but = f" and not ({' or '.join(sorted(f'net {net}' for net in out))})" if out else ""
    return {"sensor.interface": interface, "sensor.filter": f"({within}){but} and not vlan"}


# Where the sensor interface's own addresses come from, as the capture record names it (`sensor_addresses_from`). The
# in-image wrapper does not read them yet: the probe of what it can read has not run.
# Until then the list is the stand-in's, which names none, and the record says so, so no reader takes it as read.
SENSOR_ADDRESSES_STAND_IN = "stand-in, not yet read from the wrapper"
# What the run record's `egress` says of a call with no network at all, in the one shape both kinds write: a
# `network: none` profile (_road) and one that reads a stored recording, as a Zeek parse does (record_egress).
NO_NETWORK_EGRESS = {"network": container.NONE, "allowed": None, "port": None}


def sensor_addresses(slots: dict[str, str], values: dict[str, Any]) -> tuple[list[str], str]:
    """The addresses of the sensor's interface, and where the list came from. A stand-in until the wrapper reads them:
    it names no address, and says it is the stand-in. The
    capture lane sets aside every login with an end at a listed address and counts it aloud (findings.capture_ours), so
    the machine Knight runs on, which a local sensor's interface belongs to, is never a client's server or client. Tests
    fill it through their own fixture."""
    return [], SENSOR_ADDRESSES_STAND_IN


def capture_facts(slots: dict[str, str], values: dict[str, Any]) -> dict[str, Any]:
    """What a capture call's run record says of how it records, as `capture`: the sensor, its interface, the filter, the
    keep word, `guarded` false, since no egress guard holds a container on its host's own network,
    and the interface's own addresses with where they came from (sensor_addresses, a stand-in until the wrapper reads them); {} for every
    other call, whose record keeps its shape."""
    if "sensor.interface" not in slots:
        return {}
    own, came_from = sensor_addresses(slots, values)
    return {"capture": {"sensor": values["sensor"], "interface": slots["sensor.interface"], "filter": slots["sensor.filter"],
                        "keep": values["keep"], "guarded": False, "sensor_addresses": own, "sensor_addresses_from": came_from}}


# What ended a capture (capture_end), and why a capture with no record is a failure of the tool.
CAPTURE_ENDS = ("duration", "size", "early")
NO_RECORDING = "the capture tool finished and wrote no recording, so nothing says what crossed the segment"
NOT_THE_KEEP_WORDS_LENGTH = "the recording was made at another snapshot length than the call's keep word sets, so nothing from it is used or kept"


def capture_end(size: int, seconds: Any, values: dict[str, Any]) -> str:
    """What ended a capture whose file holds `size` bytes and whose container ran `seconds`: `size` when the file reached
    dumpcap's size stop, `duration` when the container ran as long as the call's stop_after asked, and `early` for
    neither, as when the interface went down, which dumpcap says only on standard error and still exits 0 for. So a
    recording that covers less time than its call asked for never reads as one that covered it all."""
    if size >= profile.CAPTURE_STOP_KB * 1000:
        return "size"
    asked = str(values.get("stop_after")).partition(":")[2]
    return "duration" if asked.isdigit() and isinstance(seconds, (int, float)) and seconds >= int(asked) else "early"


def file_capture(result: Result, extra: dict[str, Any], named: list[dict[str, Any]], values: dict[str, Any], size: int, framed: FramedCapture | None = None) -> None:
    """File a capture call's one record in `captures` and say in the record's `capture` what ended it (capture_end).

    A capture with no record fails as the tool's: dumpcap writes its headers even when no packet crossed. So does one
    whose file names another snapshot length than the call's keep word sets (profile.CAPTURE_SNAPLEN), since the owner's
    consent covers that much of each packet and no more; the parser has already held every packet to the length named.
    `tested` is false for a capture that saw no packet: its filter leaves out every frame with a virtual network tag, so an
    empty recording says nothing of the segment.

    The recording takes its name in the evidence store here and nowhere before (`framed`): one the parser or this check
    refuses may hold more of each packet than its owner agreed to, so it is not kept."""
    held = profile.CAPTURE_SNAPLEN.get(str(values.get("keep")))
    why = NO_RECORDING if len(named) != 1 else NOT_THE_KEEP_WORDS_LENGTH if str(named[0].get("snaplen")) != held else None
    if why is not None:
        result.status, result.failure_class, result.reasons = "failed", failure.TOOL, [why]
        extra["failure"] = "parser"
        return
    result.captures = named
    if framed is not None and result.evidence_sha256 is None:
        extra["members"] = framed.link()
        result.evidence_sha256 = extra["members"][0]["sha256"]
    extra["capture"] = {**(extra.get("capture") or {}), "ended": capture_end(size, extra.get("seconds"), values),
                        "tested": bool(named[0].get("packets"))}


# What Zeek's own script, containers/zeek/knight_rows.zeek, exits with, and what each says. Either ends a call that
# reads a stored recording before a row the parser would refuse is written, so neither is a fault of the parser or of
# the recording's parse: 40 before its rows pass zeek_v1's caps, and 41 when a connection inside a tunnel is seen though
# every tunnel analyzer is off. The script's constants too_much_exit and tunnel_exit hold the same numbers.
ZEEK_TOO_MUCH_EXIT, ZEEK_TUNNEL_EXIT = 40, 41
READ_EXITS = {
    ZEEK_TOO_MUCH_EXIT: "the recording holds more than Knight reads: Zeek stopped before its rows passed what zeek_v1 takes, so none is kept",
    ZEEK_TUNNEL_EXIT: ("a tunnel wall ended the run: Zeek saw a connection inside a tunnel, whose addresses are off the segment, "
                       "so none of its rows is kept"),
}
# Why the rows of a call that reads a stored recording are refused when one names no end on the call's capture segment.
# Fixed words, since a row's addresses are what a stranger sent.
TRAFFIC_OFF_SEGMENT = "a Zeek row names a connection with no end on the call's capture segment"
# The same rule's words for a row with an end on an address the scope in force excludes, or on a segment whose owner agreed
# to less: the capture's filter left both out, so only a scope signed anew since the capture names one, and the refusal is
# the operator's, never the target's.
TRAFFIC_EXCLUDED_ROW = ("a Zeek row names a connection with an end on an address the signed scope now excludes, or on a segment whose "
                        "owner agreed to less than this recording keeps, which the capture's filter left out, so the scope was signed "
                        "anew since the capture and no Zeek row is kept")
# The same rule's words for a scope whose exclusions, or a segment whose owner agreed to less, name a host by a name, which
# has no address to compare.
TRAFFIC_EXCLUDED_NAME = "the signed scope excludes a host by a name, which has no address to compare, so no Zeek row is kept"
TRAFFIC_LESS_NAME = ("the signed scope lists a capture segment by a name whose owner agreed to less than this recording keeps, "
                     "so no Zeek row is kept")
# Why Zeek's rows are refused when nothing shows Zeek read the whole recording the call named: the capture's
# own record is not there to count against, or Zeek's last row counts other packets than that record.
ZEEK_NO_CAPTURE = "no finished capture record of this engagement holds the recording Zeek read, so nothing counts its packets"
# Until a probe shows that Zeek's raw_packet counts what tshark_v1 counts, a difference is not
# known to be Knight's fault or the target's, so the words say only that the counts differ, and no row is kept.
ZEEK_PACKETS_DIFFER = "Zeek's last row counts other packets than the capture's own record: the counts differ, and no row is kept"
# The link types, as the capture's own record names them (parse.tshark_v1's link_type), whose packets Zeek has been
# shown to read into rows: Ethernet (1). Zeek counts a packet of a link type it does not open, prints no row and no
# error, and its last row agrees with the record, so an empty answer would read as "nothing found" when nothing was
# read. A type joins this list once a probe shows Zeek's rows of a recording of it.
ZEEK_LINK_TYPES = frozenset({1})
ZEEK_LINK_TYPE = "the recording is of a link type Zeek has not been shown to read, so an empty answer is no sign of nothing found, and no Zeek row is kept"
# What a call that reads a stored recording says when it exits 0 with words on its standard error:
# Zeek writes a fault of its script there and goes on, so a row may be missing, and none is kept. Docker writes its
# own warnings to the same stream, such as one on a kernel with no swap limit, and that fails the call too, in these
# words, which name Zeek though Docker spoke: the stream is kept as its hash alone, so the words cannot tell the two
# apart, and the first live run on the sensor shows whether its daemon says anything there.
READ_SPOKE = ("Zeek wrote to its standard error, where it reports a fault of its script or of the recording and reads on, "
              "so a row may be missing and none is kept")


class OwnRefusal(parse.ParseError):
    """A refusal of Zeek's rows that no packet a stranger sends is known to cause, so it is never counted as the
    target's: the capture's own record missing, or of a link type Zeek is not shown to read, and a scope in force that
    names a host or a segment by a name. Other packets than Zeek's last row counts are not known
    to be anyone's doing until a probe has read a frame Zeek may not count, such as one with a broken head, and are
    filed as Knight's own meanwhile (ZEEK_PACKETS_DIFFER). Its words are fixed and quote nothing, so _execute's clause
    for it gives them as the reason, with its class, and `harness` as the failure whatever the class:
    neither Knight's own fault nor a signed scope's own rule is the target's doing, and `harness` is a
    word run.FAILURES holds that graph.COUNTED_FAILURES and rules/caps.py COUNTED leave out, so no job is counted as
    failing for it. A row off the segment stays a plain ParseError, the parser's."""

    def __init__(self, words: str, failure_class: str) -> None:
        super().__init__(words)
        self.failure_class = failure_class


def read_exit(code: int, capture: FramedCapture | None) -> str | None:
    """The reason for a call that reads a stored recording (_exit_reason's `reads`) whose tool chose exit `code` itself
    (READ_EXITS), or None.

    Only the in-image wrapper's frames can show that Zeek chose the code: the stream verified to an end of that status
    with no kill, or its one member came as an empty frame measuring it (as _framed_started reads them). Any other
    shape, and any other code, keeps _exit_reason's words."""
    if code not in READ_EXITS or capture is None or capture.fault is not None:
        return None
    end = capture.end
    chose = (capture.error is None and end is not None and end.status == code and not end.kill) or (
        capture.error is not None and capture.error.reason == "empty" and capture.error.exit_status == code)
    return f"tool exited with {code} ({READ_EXITS[code]})" if chose else None


def traffic_on_segment(records: list[dict[str, Any]], call: dict[str, Any], verified_scope: dict[str, Any], keep: Any) -> None:
    """Refuse (parse.ParseError, in fixed words) the rows Zeek read unless each has one end on a capture segment of the
    signed scope that holds the call's target, and neither end on an address or range the scope excludes, nor on a
    capture segment whose owner agreed to less than `keep`, the keep word the recording was made at.

    One end, not both: the capture's filter keeps any packet with one end on the segment, so a row of a connection to
    the world outside is a row of the segment. The rest is capture_slots's rule asked again of the scope in force now,
    since a scope signed anew between the capture and this call may exclude more: an excluded address, and
    a listed segment whose owner agreed to less than this recording keeps, or to nothing, were left out of the capture's
    filter, so a row that names one is not kept, and its refusal is the operator's (OwnRefusal, TRAFFIC_EXCLUDED_ROW), since
    only a scope signed anew since the capture can name one: no packet can. A row with no end on the segment is the one
    the target's packets can cause, and stays a plain ParseError. An exclusion or such a segment that is a name has no
    address to compare, so the rows are refused whole, as the capture itself would be.
    """
    try:
        target = ipaddress.ip_address(addresses.canonical(gate_canonical(str(call.get("target")))))
        ends = [[ipaddress.ip_address(str(record.get(key))) for key in ("orig_address", "resp_address")] for record in records]
    except (ValueError, addresses.AddressError) as exc:
        raise parse.ParseError(TRAFFIC_OFF_SEGMENT) from exc

    def rows(name: str) -> list[Any]:
        value = verified_scope.get(name)
        return value if isinstance(value, list) else []

    allowed = [c.get("segment") for c in rows("capture_consent") if isinstance(c, dict)
               and (keep == scope.CAPTURE_KEEP_DEFAULT or c.get("keep", scope.CAPTURE_KEEP_DEFAULT) == keep)]
    less = [seg for seg in rows("capture") if seg not in allowed]
    if [entry for entry in rows("excluded") if _range(entry) is None]:
        raise OwnRefusal(TRAFFIC_EXCLUDED_NAME, failure.OPERATOR)
    if [seg for seg in less if _range(seg) is None]:
        raise OwnRefusal(TRAFFIC_LESS_NAME, failure.OPERATOR)
    segments = [net for seg in rows("capture") if seg in allowed and (net := _range(seg)) is not None
                and net.version == target.version and target in net]
    excluded = [net for entry in [*rows("excluded"), *less] if (net := _range(entry)) is not None]
    for pair in ends:
        if not any(end in net for end in pair for net in segments if end.version == net.version):
            raise parse.ParseError(TRAFFIC_OFF_SEGMENT)
        if any(end in net for end in pair for net in excluded if end.version == net.version):
            # The capture's filter left these out, so no packet names one: the scope was signed anew since.
            raise OwnRefusal(TRAFFIC_EXCLUDED_ROW, failure.OPERATOR)


def traffic_held(kept: list[dict[str, Any]], call: dict[str, Any], prof: profile.Profile, values: dict[str, Any],
                 verified_scope: dict[str, Any], output: bytes, reader: records.Reader | None) -> None:
    """Refuse (parse.ParseError, in fixed words) Zeek's rows unless each stands on the call's segment under the scope in
    force (traffic_on_segment, at the keep word the recording was made at) and Zeek read the whole recording the call
    named: the packets its last row states (parse.zeek_end) are the packets the capture's own record counts, the record
    of the finished tshark call capture_member opened the recording by, and that record names a link type
    Zeek is shown to read (ZEEK_LINK_TYPES). A profile that reads no recording, or a run with no reader of the
    engagement, has no such record, and its rows are refused. Each refusal but a row off the segment is Knight's own or
    the operator's (OwnRefusal): the record is checked first, since the keep word the rows are held at is its own."""
    name = next((k for k, spec in prof.data["inputs"].items() if spec.get("type") == "capture_ref"), None)
    try:
        found = stored_capture(call, values[name], reader) if name is not None and reader is not None else None
    except records.RecordError as exc:
        raise OwnRefusal(ZEEK_NO_CAPTURE, failure.INFRA_FATAL) from exc
    if found is None:
        raise OwnRefusal(ZEEK_NO_CAPTURE, failure.INFRA_FATAL)
    if found[1]["captures"][0].get("link_type") not in ZEEK_LINK_TYPES:
        raise OwnRefusal(ZEEK_LINK_TYPE, failure.OPERATOR)
    traffic_on_segment(kept, call, verified_scope, (found[1].get("capture") or {}).get("keep"))
    if parse.zeek_end(output)["packets"] != found[1]["captures"][0].get("packets"):
        raise OwnRefusal(ZEEK_PACKETS_DIFFER, failure.INFRA_FATAL)


def call_daemon(prof: profile.Profile, call: dict[str, Any], verified_scope: dict[str, Any], cls: str = "") -> daemons.Daemon:
    """The daemon the call's containers run on: the sensor's own for a capture call (daemons.sensor), with no fallback,
    and daemons.for_call's, by the lane and the class `cls` the gate judged the call by, for every other.

    A sensor whose context reaches the lanes daemon is refused, since the gate knows that daemon by the name "lanes" and
    could not keep other work off it. The one exception is a CI runner beside its root-owned marker, whose one daemon
    stands in for the sensor (beside_ci_marker), as it stands in for knight-net."""
    if not profile.records_traffic(prof.data):
        return daemons.for_call(call["lane"], verified_scope, cls)
    found = daemons.sensor(call["inputs"]["sensor"], verified_scope).daemon
    if daemons.one_socket(found.host, of_lanes(lambda lanes: lanes.host)) and not beside_ci_marker():
        raise daemons.DaemonError(SENSOR_IS_LANES)
    return found


def of_lanes(read: Callable[[daemons.Daemon], str]) -> str:
    """What `read` says of the lanes daemon, which a sensor's is told apart from. A Docker program or a settings file that
    cannot be opened is a DaemonError, so a capture is refused and never ends in a traceback."""
    try:
        return read(daemons.lanes())
    except OSError as exc:
        raise daemons.DaemonError(f"the lanes daemon cannot be asked who it is ({exc.strerror or type(exc).__name__}), so nothing tells it from the capture sensor's") from exc


def sensor_identity(prof: profile.Profile, call: dict[str, Any], verified_scope: dict[str, Any], box: container.Backend) -> dict[str, Any]:
    """What the daemon behind `box` says it is (its identity), refused as a DaemonError for a capture call when its id is not
    the one the signed scope gives the sensor. A docker context is a name on the operator's machine that
    can be pointed anywhere, and private ranges repeat between networks, so without this a capture of another network ran
    under the same approval. The id is the daemon's own word: it tells two honest daemons apart, not a dishonest one.

    The lanes daemon is asked too, each time, since two sockets can lead to one daemon, which call_daemon's look at the sockets
    cannot see: one that does not answer refuses the capture, as nothing then tells the two apart."""
    ident = box.identity()
    if not profile.records_traffic(prof.data):
        return ident
    if ident["id"] != daemons.sensor_entry(call["inputs"]["sensor"], verified_scope)[3]:
        raise daemons.DaemonError(SENSOR_ANOTHER.format(name=call["inputs"]["sensor"]))
    if not beside_ci_marker() and of_lanes(lambda lanes: str(container.backend(lanes).identity()["id"])) == ident["id"]:
        raise daemons.DaemonError(SENSOR_IS_LANES)
    return ident


def call_backend(prof: profile.Profile, call: dict[str, Any], verified_scope: dict[str, Any], cls: str = "") -> container.Backend:
    """The backend of the call's daemon (call_daemon). A capture call's sensor is asked who it is at once, before an image is
    looked for or built there; the run loop asks again after the builds, which can take minutes (sensor_identity)."""
    box = container.backend(call_daemon(prof, call, verified_scope, cls))
    if profile.records_traffic(prof.data):
        sensor_identity(prof, call, verified_scope, box)
    return box


def capture_sensor(call: dict[str, Any], verified_scope: dict[str, Any], prof: profile.Profile | None = None) -> str | None:
    """The id the signed scope gives the daemon of a capture call's sensor, which the call's args_sha256 binds; None for every other call."""
    prof = prof or profile.load(str(call.get("lane")), str(call.get("tool")), catalog_profile=call.get("profile") or None)
    return daemons.sensor_entry(call["inputs"]["sensor"], verified_scope)[3] if profile.records_traffic(prof.data) else None


def sensor_lines(call: dict[str, Any], verified_scope: dict[str, Any]) -> list[str]:
    """What the person who signs a capture is shown beside its command line, which names no machine: the sensor, the segments this call records there and
    its daemon's id, all from the scope and each quoted as the command line's words are. None for every other call."""
    if capture_sensor(call, verified_scope) is None:
        return []
    prof = profile.load(str(call.get("lane")), str(call.get("tool")), catalog_profile=call.get("profile") or None)
    name, _interface, segments, daemon_id = daemons.sensor_entry(call["inputs"]["sensor"], verified_scope)
    target = addresses.canonical(gate_canonical(str(call.get("target"))))
    recorded = capture_recorded(prof.values(call["inputs"]), target, verified_scope, segments)
    return [f"it records on sensor {json.dumps(name)}, whose daemon is {json.dumps(daemon_id)}, the traffic of {json.dumps(list(recorded))}"]


def call_digest(prof: profile.Profile, call: dict[str, Any], verified_scope: dict[str, Any], template: list[str], family: int) -> str:
    """The call's args_sha256: its command line and family and, for a capture call, the id the signed scope gives its
    sensor's daemon, so an approval signed for one machine never covers another the scope names later under the same sensor
    name."""
    return profile.args_sha256(template, family=family, sensor=capture_sensor(call, verified_scope, prof))


def running_daemon(prof: profile.Profile, call: dict[str, Any], ident: dict[str, Any]) -> str:
    """The daemon the gate's second ask names, from what the daemon itself answered (`ident`): the sensor's name for a
    capture call on the daemon that sensor's context names, and daemons.role's word for anything else. A VM's daemon is
    always that VM's, whatever the sensor is called."""
    role = daemons.role(daemons.Daemon(ident["name"], ident["host"]))
    if role == daemons.LANES and profile.records_traffic(prof.data) and ident["name"] == call["inputs"]["sensor"]:
        return str(ident["name"])
    return role


def call_isolation(prof: profile.Profile, isolation: container.Isolation) -> container.Isolation:
    """`isolation` as it is; for a profile that reads a stored recording, the same spec with no network at all, since other
    people's traffic goes in; and, for the one profile that records traffic, on its sensor host's own network
    with nothing a guard would use (container.SENSOR): the labels, the deadline, the output cap, the holder and the
    seccomp hash stay, so a halt and the hard deadline hold a capture call as they hold any other."""
    if not profile.unguarded(prof.data):
        return isolation
    network, mode = (container.HOST_NETWORK, container.SENSOR) if profile.records_traffic(prof.data) else (container.NONE, container.NONE)
    return replace(isolation, network=network, mode=mode, allowed=None, port=None, guard_image=None, until=None)


def gate_fields(prof: profile.Profile, call: dict[str, Any]) -> dict[str, Any]:
    """What the harness hands the gate beside the call, at both asks.

    What the profile says of its container (profile.gate_fields). For a capture lane call, the sensor its inputs name and how much of each packet
    they keep, as sensor_ref and keep: the gate runs a capture call only on a sensor the signed
    scope names for its segment, with the network owner's consent covering that keep word. Each is taken from the
    call's inputs alone and is None when they hold no such text, so a field the call carries beside its inputs never
    stands in for one, and a call that names none is refused (gate.rego, capture_ok).
    """
    return profile.gate_fields(call, prof) | daemons.capture_fields(call)


def ports_and_scripts(named: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]] | None]:
    """An nmap call's records in two: its ports, and what its scripts said, None when no script said anything."""
    return [r for r in named if not parse.nmap_script(r)], [r for r in named if parse.nmap_script(r)] or None


def _execute(
    call: dict[str, Any],
    verified_scope: dict[str, Any],
    public_key: Path,
    approval_doc: dict[str, Any] | None = None,
    ledger_path: Path | None = None,
    allow_rootful: bool = False, dry_run: bool = False,
    lane_stopped: Callable[[], str | None] | None = None,
    batch_doc: dict[str, Any] | None = None,
    prover: authorize.Prover | None = None,
    run_stopped: Callable[[], str | None] | None = None,
    run_killed: Callable[[], tuple[str, str] | None] | None = None,
    per_target: int = 1,
    reader: records.Reader | None = None,
    *, call_id: str,
    held: Callable[[], bool] | None = None,
    kept: contextlib.ExitStack,
    statuses: tuple[str, ...] = findings.CANDIDATE, at_decoy: Callable[[], None] | None = None,
    scope_moved: Callable[[], tuple[str, bool] | None] | None = None, of_plan: bool = False,
) -> Result:
    """execute's body, run under the lease of the call id execute minted. `kept` is execute's stack, which removes a
    framed call's temporary member files on every way out (FramedCapture.discard)."""
    if approval_doc is not None and batch_doc is not None:
        raise RunError("give a call its own approval or a batch approval, not both")
    if type(per_target) is not int or per_target < 1:
        raise RunError(f"per_target {per_target!r} must be a whole number from 1")
    attempt = 1
    # Fields only the harness may set; a caller's value is discarded.
    call = {k: v for k, v in call.items() if k not in ("approval", "subject_kind", *profile.dropped_fields(call.get("lane")), *HARNESS_ONLY, *gate.EMBEDDED_FIELDS, *EXEC_FIELDS)}
    call |= profile.subject_fields(call.get("lane"))
    call, too_deep = recordable(call)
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
    missing = [f for f in required(call) if not isinstance(call.get(f), str) or not call[f]]
    if missing:
        raise RunError(f"call is missing {', '.join(missing)}")
    if (wrong := subject_problem(call)) is not None:
        raise RunError(wrong)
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

    noted: dict[str, Any] = {}  # What the harness notes beside the call (api_map_slots), in every record written after it.
    def recorded(result: Result) -> Result:
        """`result`, with its run record written when this is no dry run and the call can have its writer card."""
        if dry_run:
            return result
        refused = card_refusal()
        if refused is not None:
            return refused
        result.record = write_record(result, {"plan": ref, "call_id": call_id, **noted})
        return result

    if too_deep or refused_family:
        # Before the first gate ask: a call no record can hold, a family the harness does not know, or one an address target is not of.
        return recorded(Result("refused", call, reasons=[str(too_deep or refused_family)], failure_class=failure.POLICY))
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
    slots = {**({"target": call["target"]} if "target" in call else {}), "limits.requests_per_second_per_target": str(rate)}
    # Slots filled with the address, after args_sha256 is taken: a plant's own document id (document_slots).
    late: dict[str, str] = {}
    # A plant's document, which its start entry carries as plant_doc, and the started plant a remove deletes: set
    # below for a canary-plant call alone, and written to the chain only once the call starts.
    plant_doc: dict[str, Any] | None = None
    removes: dict[str, Any] | None = None
    # The address the plant a remove deletes reached, from its start entry: the remove runs only at that address.
    plant_address: Any = None
    try:
        account_elsewhere(call, inputs)
        # The file for the catalog profile the gate classes, so the command that runs is the one the gate judged.
        # Read once: the command line, the container's limits and exec_sha256 all come from these bytes.
        prof, _, raw = profile.read(call["lane"], call["tool"], catalog_profile=call.get("profile"))
        prof, values = smugglex_held(burst_held(prof.as_called(inputs), rate, per_target), rate, per_target)  # a race call's burst and a smugglex call, each held to its share of the rate
        # A one-port profile reaches the port its typed input names, and only that port: the gate checks it and the guard opens it.
        egress_port = prof.egress_port(inputs)
        # The MCP server a lane mcp call reaches, and the Caldera server caldera-import reads, are the signed scope's
        # entries for the call's target and this port (profile.scope_servers).
        call |= profile.scope_servers({**call, "egress_port": egress_port}, signed_scope)
        # So is the API definition a web API scan reads: the entry for its pin, target, port and scheme.
        call |= profile.api_fields({**call, "egress_port": egress_port}, signed_scope, values)
        # The other server an audience profile names comes from the signed scope too, before anything starts.
        resolved = foreign_servers(prof, inputs, call.get("mcp_server"), signed_scope)
        if resolved is not inputs:
            inputs = call["inputs"] = resolved
        # A stdin key comes only as a token table row, the confirm route's or an account route's (account_slots, key_route),
        # before the gate.
        slots |= account_slots(prof, call, egress_port, signed_scope)
        account, kind = account_route(prof, call)
        token_row, token_server = key_route(prof, call, inputs) if not account else (None, None)
        # The first of the two stops for a key call behind the egress proxy (TOKEN_BEHIND_PROXY says why and where).
        if (token_row is not None or account) and prof.proxy is not None:
            raise profile.ProfileError(TOKEN_BEHIND_PROXY)
        # A browser map's first refusals, then sealed evidence with no reader, before any docker command (early_refusal).
        if (early := early_refusal(prof, values, call, signed_scope, reader, dry_run)) is not None:
            return recorded(Result("refused", call, reasons=[early[0]], failure_class=early[1]))
        replay = replay_request(call, prof, values, egress_port, reader, public_key=public_key, verified_scope=signed_scope, statuses=statuses)
        if replay is not None:
            slots |= replay[0]
            call["replay_of"] = replay[1]
        # The ai endpoint's, mcp server's and API definition's slots, each from the signed scope entry the harness set on
        # the call (endpoint_slots).
        ai, mcp, api = endpoint_slots(call, egress_port, signed_scope)
        slots |= ai | mcp | api
        slots |= api_map_slots(prof, call, values, egress_port, reader, noted) | stealth_slots(prof, call, rate, per_target, reader, noted)[0]  # the API mapper's list; a disguised crawl's seed
        # An ai lane profile's objective, brief and obtain form, from the signed scope entries its objective_ref, brief_ref
        # and obtain_ref inputs name (entry_slots), and a planting profile's canary, the scope's one entry for the endpoint the harness set on the call.
        # The canary field holds that entry's id and is set here alone; a profile that plants nothing carries none.
        slots |= entry_slots(prof, values, call, egress_port, signed_scope) | script_slots(prof, values, call.get("target"), rate) | confirm_seal(prof, values, call, ref is not None or (dry_run and of_plan), dry_run, approval_doc is not None)
        # So is the id of the one document a canary-plant call writes or deletes (document_slots).
        planted = canary_slots(prof.template(inputs, family=family), call.get("ai_endpoint"), signed_scope)
        if planted is not None:
            call["canary"] = planted[0]
            slots |= planted[1]
            early, late = document_slots(prof, prof.template(inputs, family=family), values, call.get("engagement"), planted[0], call_id)
            slots |= early
            if late:
                # Derived before the call starts, so a plant that never finishes still names its document in the chain,
                # with the port it reached, which its remove is held to (started_plant).
                plant_doc = {"document": late[profile.CANARY_DOC_SLOT], "canary": planted[0], "endpoint": call.get("ai_endpoint"),
                             "port": egress_port}
            elif early and not dry_run:
                # A remove deletes only a document a started plant of this engagement holds; a dry run is signed ahead,
                # so it is checked when the call runs.
                removes, plant_address = started_plant(call["engagement"], prof, values, early[profile.CANARY_DOC_SLOT], planted[0],
                                                       call.get("ai_endpoint"), call.get("target"), egress_port)
        # A profile that opts in to the egress proxy: the proxy's address and the trust file's path, the harness's own.
        if prof.proxy is not None:
            slots |= PROXY_SLOTS
        # The call's family's own command line: nmap's carries -6 for family 6 (profile.family_args).
        template = prof.argv(inputs, slots, family=family)
        # A slot left unfilled would reach the container as its own braces, so such a call stops here.
        if (unfilled := unfilled_slot_reason(template, ai, mcp, api)) is not None:
            raise profile.ProfileError(unfilled)
    except (profile.ProfileError, findings.FindingError, audit.LockTimeout) as exc:
        return recorded(Result("refused", call, reasons=[str(exc)], failure_class=exc.failure_class if isinstance(exc, audit.LockTimeout) else failure.POLICY))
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
    digest = call_digest(prof, call, verified_scope, template, family)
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
        # And a disguised mark the parser disagrees with, from the bound catalog row.
        if (refused := bound_refusal(prof, bound)) is not None:
            raise binding.BindingError(refused)
        call["exec_sha256"] = binding.digest(bound)
        # The most stdout this call keeps, from the members the hash covers, so the cap it runs under is the one it records.
        output_cap = binding.output_cap(bound)
        # The seccomp file's hash the members bound, which the container runs under or not at all: Docker._run hands it to
        # container._seccomp_copy before the call's commit, which refuses a file whose bytes no longer have it.
        seccomp_sha256 = bound.get("seccomp_sha256")
    except binding.BindingError as exc:
        # A BindingError caused by one of CATALOG_UNREAD comes only from the hash's catalog read (binding.read_catalog
        # and binding._entry): the catalog changed after the grandfather read above, and its message gets the same care.
        if isinstance(exc.__cause__, CATALOG_UNREAD):
            result = catalog_refused(call, exc, argv=template)
        else:
            result = Result("refused", call, reasons=[str(exc)], argv=template, failure_class=failure.of_error(exc, failure.POLICY))
        if not dry_run:
            result.record = write_record(result, {"plan": ref, "call_id": call_id, **noted})
        return result
    # The change log object of a call that can change data on its target (changelog.change), from values already hashed,
    # so a call that would run unlogged is refused before the dry run returns.
    change, refused_change = changelog.change(call, bound, slots, values, egress_port)
    # Before the dry run returns, so batch signing and knight approve --call never sign a control on other work.
    refused_control = control_refusal(call, prof, values, catalog_raw) or refused_change
    if refused_control is not None:
        result = Result("refused", call, reasons=[refused_control], argv=template, failure_class=failure.POLICY)
        if not dry_run:
            result.record = write_record(result, {"plan": ref, "call_id": call_id, **noted})
        return result
    lookup_prof =lookup_read[0] if lookup_read is not None else prof
    if egress_port is not None:
        call["egress_port"] = egress_port
    # The proxy's mode, set by the harness from the profile its exec_sha256 binds; a caller's value was dropped above.
    if prof.proxy is not None:
        call["egress_proxy"] = prof.proxy["mode"]
    extra: dict[str, Any] = {"image": prof.data.get("image") or f"build:{prof.data.get('build')}", "profile_id": prof.data.get("id"), "exec_sha256": call["exec_sha256"], "plan": ref, "call_id": call_id, **({"account": call["account"]} if account and kind != accounts.CLOUD_TOKEN else {}), **({"owner_account": call["owner_account"]} if account and "owner_account" in call else {})}
    # The profile's MITRE ATT&CK technique ids, in its run record and its `call` entry, so a detection verdict can name
    # what each step tried. A call refused before this point, its profile unread or its hash unbuilt, carries null.
    extra.update(attack_ids=tried(prof, slots), **suggest_prompt(prof, values), **brief_digest(slots), **capture_facts(slots, values), **noted)  # and a suggest call's prompt digest and words, a briefed call's brief digest, and what api_map_slots noted
    # Its MITRE ATLAS ids (an ai or mcp profile's, profile.ATLAS_LANES), from the loaded profile alone, only when it names
    # one: the run record takes `extra` whole, so a key set for every call would change every record's shape. Nothing
    # that reads attack_ids (the Joust, the ATT&CK Navigator layer) reads this.
    if prof.atlas:
        extra["atlas_ids"] = list(prof.atlas)
    # A profile that declares a model pipe runs only with [model_pipe] naming a local model pinned by digest and with
    # a model budget in the signed scope's limits (modelpipe.prepare), so a dry run says so too; nothing is reserved yet.
    pipe_config: dict[str, Any] | None = None
    if prof.model_pipe is not None:
        pipe_config, pipe_refused = modelpipe.prepare(verified_scope)
        if pipe_refused is not None:
            result = Result("refused", call, reasons=[closing_off(values, pipe_refused)], argv=template, failure_class=failure.POLICY)
            if not dry_run:
                result.record = write_record(result, extra)
            return result
    if dry_run:
        return dry_result(call, prof, family, template)
    # The input members the call pins, checked against their pinned hashes before anything is looked up, claimed or
    # started. A mismatch is Knight's own refusal: the call's inputs are the harness's, never the target's.
    checked: dict[str, bytes] = {}
    member_refusal = check_output_manifest(prof, output_cap) or check_input_members(prof, values, checked) or capture_member(prof, call, values, reader, checked)
    # A wrapped call hands each checked member to its container as input frames, by the pin the call names; a call that
    # is not wrapped, or whose profile declares no sha256 or capture_ref input, sends none. What no control header can carry, an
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
    if token_row is not None:
        # A token call's slot is read here, never in a dry run, before the owner's proof lookups, the gate and any name
        # lookup: a slot with no token, a stale one or one the chain does not name refuses the call in
        # toolkey.open_for_call's own words (toolkey.ready). Nothing is opened; the open after the gate asks again.
        try:
            key_ready(call, prof, signed_scope, token_row, token_server, credential._now(), plan=ref, bound=slots.get(profile.CONFIRM_SEAL_SLOT))
            slot_refusal = None
        except toolkey.ToolKeyError as exc:
            slot_refusal = Result("refused", call, reasons=[str(exc)], argv=template, failure_class=failure.of_error(exc, failure.POLICY))
        except audit.LockTimeout as exc:
            slot_refusal = Result("refused", call, reasons=[str(exc)], argv=template, failure_class=exc.failure_class)
        if slot_refusal is not None:
            slot_refusal.record = write_record(slot_refusal, extra)
            return slot_refusal
    # The class the profile names is a gate input, judged against the tool's catalog minimum. A profile
    # that names none adds no key and the gate reads runc; the call and its claim carry no class, while the record's
    # runtime entry names the class the call ran under (runc when the profile names none).
    gate_class = gate_fields(prof, call)
    # The gate has no network, so the harness checks the owner's proof and hands the gate the result.
    prover = prover or authorize.Prover(public_key=public_key)
    verified_scope = prover.attach(verified_scope, call.get("target"), call.get("artifact")) if call.get("lane") != "cloud-audit" else prover.attach_cloud(verified_scope)

    # The containers of the lookup or the tool last started, named here so a call that may still run can name them.
    may_run: list[str] = []

    def refuse(reasons: list[str], cls: str, stop_lane: bool = False, by_gate: bool = False, run_wide: bool = False) -> Result:
        result = Result("refused", call, reasons=reasons, argv=template, stop_lane=stop_lane, gate_refused=by_gate, run_wide=run_wide, failure_class=cls,
                        gate_no_answer=extra.get("gate_no_answer"))
        return record_refusal(result, extra, may_run, at_decoy)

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
        stop = verdict.stop_lane or prover.decoy_reason(verified_scope, call.get("target")) is not None  # a decoy stops the lane; a call on a binary has no target
        cls = failure.DECOY if stop else failure.POLICY if verdict.run_wide else failure.TARGET_CAUSED
        return refuse(verdict.reasons, cls, stop, by_gate=True, run_wide=verdict.run_wide)

    def failed_run(exc: RunError, argv: list[str]) -> Result:
        # Knight killed the container at the profile's timeout, or could not run it: neither is the target's doing. A
        # seccomp file or folder that refused the call before its commit is Knight's own state, which no retry mends.
        timed_out = isinstance(exc.__cause__, subprocess.TimeoutExpired)
        cls = failure.TOOL if timed_out else failure.INFRA_FATAL if isinstance(exc, container.SeccompError) else failure.INFRA_TRANSIENT
        result = Result("failed", call, reasons=[str(exc)], argv=argv, failure_class=cls)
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
        # No run record is written and the dispatcher hands the call back to the caller. Nothing of the call reaches the
        # chain, save one case: a proxied call held after egress.issue (below) leaves its closed egress_authority make
        # and end pair there, written before the hold landed.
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
    paused, halts_seen = pause_check(call["engagement"], call["run_id"], public_key, verified_scope)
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
            call.update(planned_as(call["engagement"], ref))
            if "approval" not in call:
                # A rank its recorded plan lists as waiting for a signature, checked against the audit chain:
                # plan bookkeeping, refused before the gate like a claim, so it never reads as injection.
                waiting = decision.awaiting_signature(call, ref, verified_scope)
                if waiting:
                    extra["claim_refused"] = True
                    return refuse([waiting], failure.POLICY)
        # A call bound to this thread (observe.bind, knightd's pump) is named in its qualify stage, its opa eval in flight.
        with observe.stage("qualify"), observe.in_flight("opa eval"):
            # The daemon the signed scope plans for the call's lane and judged_class, the class the gate judges it by, which puts identity exploit work on knight-net, read with no Docker command (decision 0020, as amended).
            verdict = gate.ask({**call, **gate_class, "daemon": daemons.planned_daemon(call, verified_scope, judged_class := call_class(call, prof, catalog_raw))}, verified_scope, catalog=catalog_raw)
        if not verdict.allow:
            return refuse_gate(verdict)
        try:
            # One spelling from here on, after the gate judged the call as given: an IPv4-mapped address is its IPv4
            # address in the record, the guard and the tool's {resolved_ip}, and a trailing dot leaves an address an
            # address. A zone is free text and refuses. None for a call on an artifact, which reaches no address.
            target = addresses.canonical(gate_canonical(call["target"])) if "target" in call else None
        except addresses.AddressError as exc:
            return refuse([str(exc)], failure.TARGET_CAUSED)
        # The backend names its daemon first, once for the whole call: every image, lookup, guard and tool
        # container of this call goes to that one daemon. The network comes before the images, since only a lab
        # name needs the list scan's image; it asks the daemon nothing but a lab address's subnets. The daemon is the
        # one the signed scope names for the call's lane and class: knight-net for a web call, or an identity exploit call,
        # when its web_daemon says so, and never the lanes daemon in its place when knight-net's socket is not there.
        # The VM an artifact call runs in and its confinement rows, before any docker command (vm_prepare).
        generation, vm_held = vm_prepare(prof.artifact_input is not None, extra)
        if vm_held:
            return refuse(vm_held[0], vm_held[1], run_wide=True)
        try:
            box = call_backend(prof, call, verified_scope, judged_class)
            network = network_for(target, box)
            client_on_lab = client_on_lab_refusal(call["target"], target, network, verified_scope, box) if target is not None else None
        except (RunError, daemons.DaemonError) as exc:
            # The backend or its daemon could not be reached or named: Knight's own, so no run credential counts it.
            return refuse([str(exc)], failure.INFRA_TRANSIENT)
        # Which range the lab's network has is this machine's own state, which no target steers, so nothing counts it.
        if client_on_lab:
            return refuse([client_on_lab], failure.OPERATOR)
        if prof.proxy is not None and isinstance(getattr(box, "daemon", None), daemons.Daemon) and box.daemon.on_knight_net:
            # The tool's trust file is a bind mount of a host path, which knight-net's VM cannot see: refused here, before
            # any image, authority or commit, rather than failing at the tool's start.
            return refuse([PROXY_KNIGHT_NET], failure.INFRA_FATAL)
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
            with observe.stage("prepare"), images.builds_until(credential.window_end(verified_scope)):  # no build past the window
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
                # A call on no network starts neither a guard nor, on knight-re, a holder, so it readies neither image.
                guard_image = None if profile.unguarded(prof.data) else box.guard_image(call["engagement"], bound=bound["guard_image"]) if target is not None else None
                # OOM-FC: the holder image is readied and held to the build ref the call's
                # exec_sha256 is bound to, here before any claim, as the guard image is. A sandbox/holder/ folder changed after
                # the hash was taken raises SourceMoved and nothing is claimed or run; a daemon that cannot build or load
                # it (knight-re, a stale knight-net export) refuses here, before the tool runs. The tag is handed through
                # Isolation so _run never ensures one unbound at call time.
                holder_image = box.holder_image(call["engagement"], bound=bound["holder_image"]) if prof.artifact_input is None else None
                # A proxied call's egress proxy image, Knight's own folder, held to the build ref its exec_sha256 bound.
                egress_image = proxy_image(box, call["engagement"], bound["egress_proxy"]["image"]) if prof.proxy is not None else None
                relay_tag, relay_key = relay_image(box, call["engagement"], bound["relay_image"]) if profile.behind_relay(prof) else None, workflow_key(prof, kept)
                # The id the daemon gives each image the call readied, asked now, before any container: the record says
                # which images the daemon held when the call was let through, None for one it has no id for (a pinned image
                # it has not pulled). The daemon's own word, never what ran, and nothing runs by id (GA-032).
                image_ids = {"image_id": box.image_id(image), **({"guard_image_id": box.image_id(guard_image) if guard_image else None} if guard_image is not None else {})}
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
            # again here, is supply.UNTRUSTED and policy, as binding.members refuses it above, and so is the relay's
            # image not installed (relay_image), in its own words with no code.
            why = str(exc)
            return refuse([why], failure.OPERATOR if why.startswith(f"{supply.NOT_INSTALLED}: ") else failure.POLICY)
        except (images.ImageError, guard.GuardError, profile.ProfileError) as exc:
            # An image that cannot be built fails the same way on the next try; one the window cut is the window's.
            return image_refused(exc, refuse, call, extra, template)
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
        hard = commit.hard_deadline(budget, time_limit := prof.time_limit(inputs, rate), window_end)
        # Whether the hard deadline is the window end, so a tool cut or never started there was stopped by the window.
        window_bound = commit.window_bound(hard, window_end)
        try:
            # Once per call, after a build that can take minutes and before any claim or spend, so the daemon the
            # record, the chain and the claim name is the one the call's containers then run on.
            ident = sensor_identity(prof, call, verified_scope, box)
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
        # tool spec cannot run in (container.class_refusal: vm, and gvisor behind a guard, since gvisor runs only
        # with no network) fails the call before the run stop, the claim and the start, so no plan rank is spent, no
        # container starts and the call never runs under a weaker class. Knight's own failure, which no target caused,
        # so a run credential does not count it. class_refusal answers first for every guarded call, so
        # daemons.runtime_refusal decides for a call on no network alone.
        # Judged in the mode the call's spec runs in, the profile's own `network`, which the gate heard and exec_sha256
        # binds: on no network gvisor may run, and runtime_refusal decides.
        mode = prof.network or container.GUARDED
        refused_class = container.class_refusal(isolation_class, mode) or daemons.runtime_refusal(ident, isolation_class)
        if refused_class:
            unavailable = Result("failed", call, reasons=[refused_class], argv=template, failure_class=failure.INFRA_FATAL)
            extra["failure"] = "harness"
            unavailable.record = write_record(unavailable, extra, may_run)
            return unavailable
        # A call behind the relay on a daemon of no listed shape (relay_held); its own name, since `held` is the caller's hold.
        if (unmeasured := relay_held(prof, ident)) is not None:
            return refuse([unmeasured], failure.POLICY)  # counted, as the relay's refusals before the gate are
        # A call on knight-net's daemon, by name or socket, runs only on the basis judged here, inside the call, on the
        # same reply and before the run stop, the claim and the start (decision 0020, as amended). Docker Desktop behind
        # its socket, and knight-net with no confinement under it, are Knight's own state, which no target caused, and
        # stop the run, since every later call would meet them too. Off the lab a call goes through the net relay (through_route), or is refused alone.
        if daemons.Daemon(ident["name"], ident["host"]).on_knight_net:
            # Fail closed: a reply that does not say it is not Docker Desktop is refused as Docker Desktop.
            if ident.get("desktop") is not False:
                extra["failure"] = "harness"
                return refuse([NET_DESKTOP], failure.INFRA_FATAL, run_wide=True)
            if network != lab.NETWORK and (refused_off_lab := marked_off_lab_refusal(extra, call, values, catalog_raw, family, target, egress_port, lambda: authorize.own_networks(daemons.Daemon(ident["name"], ident["host"])), verified_scope)):
                return refuse([refused_off_lab], failure.POLICY)
            # One daemon serves one engagement, and a spent one none: asked before the rows, so a daemon this
            # engagement may not use is never read. A stamp that cannot be read refuses.
            stamped = net_stamp_refusal(ident["id"], call["engagement"], credential=bool(account or token_row))
            if stamped:  # a touched generation refuses this credential call alone
                return refuse([stamped], failure.POLICY, run_wide=TOUCHED_REFUSAL not in stamped)
            # The chain holds what the stamp's mark may not: an earlier call of this engagement on this daemon that ended
            # unstopped, or was refused for a failed row, each of which marks it spent. That mark may not have been
            # written, so it is tried again here. Written or not, this call is refused: the chain refuses it, and a mark
            # still missing is said beside that, as the call that could not write it said.
            chained = net_chain_refusal(ident["id"], call["engagement"])
            if chained:
                reason, cls, mark = chained
                unmarked = mark_knight_net_spent(ident["id"], call["engagement"], mark) if mark else None
                return refuse([reason, *([unmarked] if unmarked else [])], cls, run_wide=True)
            # net_chain_refusal has read and verified the chain and found no entry to refuse on, so it is absent or holds
            # no entries. If state it sealed is on disk the call is refused here, non-recorded: recording it would append
            # a call entry and so create the very chain it reports missing, clearing it for the next call.
            missing = net_missing_chain_refusal(ident["id"], call["engagement"])
            if missing:
                reason, cls = missing
                return Result("refused", call, reasons=[reason], failure_class=cls, run_wide=True)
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
                    # refused once its rows pass (docs/engineering/known-gaps.md).
                    unmarked = mark_knight_net_spent(ident["id"], call["engagement"], SPENT_ROWS.format(engagement=call["engagement"]))
                    reasons += [unmarked] if unmarked else []
                return refuse(reasons, failure.INFRA_FATAL, run_wide=True)
            stamp_refused = bind_net_stamp(ident["id"], call["engagement"])
            if stamp_refused:
                if stamp_refused[1] == failure.INFRA_FATAL:
                    extra["failure"] = "harness"
                return refuse([stamp_refused[0]], stamp_refused[1], run_wide=True)
            extra["isolation_basis"] = basis
        if generation is not None and (vm_refused := vm_refusal(call, ident, generation, call_class(call, prof, catalog_raw), extra)):
            return refuse(vm_refused[0], vm_refused[1], run_wide=True)
        # A scope signed again while this call was checked or its image built: asked first, since the read can take a while.
        moved = scope_moved() if scope_moved is not None else None
        if moved is not None:
            extra.update({"run_stopped": True} if moved[1] else {})
            return refuse([moved[0]], failure.POLICY if moved[1] else failure.OPERATOR)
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
        address: str | None = None
        if target is None:
            pass  # Nothing to look up, to screen or to prove: the call reaches no address.
        elif network != lab.NETWORK and gate.is_ip_literal(target):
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
                refused_answer, decoy = f"cannot screen the answers for {call['target']!r}: the screen raised {authorize.failed(exc)}", False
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
                early = commit.check(audit.entries(call["engagement"]), call, nonce=None, ref=ref, verified_scope=signed_scope, expect_entry=expect_entry, public_key=public_key)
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
        refused, overridden = rootless_refusal(prof, ident, allow_rootful, basis=extra.get("isolation_basis"), cls=call_class(call, prof, catalog_raw))
        if refused:
            return refuse([refused], failure.POLICY)
        if overridden:
            extra["rootful_override"] = True
        if network == lab.NETWORK and target is not None and not gate.is_ip_literal(target):
            # Where the name is looked up, written once the lookup is tried, so a lookup a stop or its guard ended
            # still names it; the record's hash in the chain's `call` entry binds it.
            extra["resolve"] = {"via": "docker", "network": network, "nameserver": guard.EMBEDDED_RESOLVER, "port": guard.DNS_PORT}
        try:
            if found is not None and found.address is not None:
                # The lowest address of the call's family every resolver returned: the one the gate judges again and
                # the guard opens.
                address = found.address
            elif target is not None:
                # An address is its own; a lab name is looked up here, behind its guard.
                lookup = f"knight-{call_id}-{attempt}-resolve"
                may_run[:] = [lookup, f"{lookup}-guard", f"{lookup}-holder"]
                address = resolve(
                    prof, target, network, call["run_id"], call["engagement"], resolve_image, backend=box, lane=call["lane"], guard_image=guard_image,
                    holder_image=holder_image, stopped=stopped, name=lookup, call_id=call_id, attempt=attempt, budget=budget, deadline=hard, window_end=window_end,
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
            # A stop refuses as that stop, the caller's hold hands the call back; else the guard, daemon or budget failed.
            mark_guard_left(exc, extra)
            if held_said:
                return held_back()
            return refuse([guard.words_with_left(exc)], stop_class() if stop_said else failure.INFRA_TRANSIENT)
        call |= {"resolved_address": address} if address is not None else {}
        # An OAST call plants the address of Knight's recorded callback listener: the harness reads the started
        # listener from the daemon and sets the harness-only fields the gate proves that address against, exactly as
        # resolved_address above is set and admission drops from a caller. A call that is not one (the catalog does not
        # list its profile under oast, or its typed oast input is 0) sets none of them and is byte for byte as before.
        # When the listener is not up as one well-formed container the OAST scan is refused here, before the gate and
        # the claim, never run with no listener (no silent downgrade).
        oast_endpoint = None
        if is_oast_call(call, values, catalog_raw):
            oast_daemon = daemons.Daemon(ident["name"], ident["host"])
            oast_endpoint = lab.oast_listener_endpoint(oast_daemon)
            if oast_endpoint is None:
                return refuse([OAST_NO_LISTENER], failure.INFRA_TRANSIENT)
            # The listener's last index now, just before the call begins, -1 when it holds no interaction yet: the lower
            # bound of this call's window, with the byte length and the SHA-256 of the bytes read, which the
            # harness keeps. A log that cannot be read whole sets no window, so the scan is refused here as
            # it is with no listener, before the gate and the claim.
            oast_snapshot = lab.oast_listener_snapshot(oast_daemon, oast_endpoint)
            if oast_snapshot is None:
                return refuse([OAST_NO_SNAPSHOT], failure.INFRA_TRANSIENT)
            call["oast_listener"] = oast_endpoint.address
            call["oast_port"] = oast_endpoint.port
            call["oast_network"] = oast_endpoint.network
            call["callback_address"] = oast_endpoint.address
            call["callback_port"] = oast_endpoint.port
            # The listener the call plants, named in the run record and bound by the chain's call entry, as the name
            # lookup's record is (extra["resolve"] above). Beside its address, port and network
            # sit the one start of the listener it was read from (the container's id and when the daemon says it last
            # started) and the last index snapshot, which the verifier compares at its own read: the same start and an
            # index that never went backwards make the listener observed for this call's window (conditions 5 and 7). The
            # length and the SHA-256 of the bytes read are what the verifier's own read must begin with.
            extra["oast_listener"] = {"address": oast_endpoint.address, "port": oast_endpoint.port, "network": oast_endpoint.network,
                                      "container": oast_endpoint.container, "started_at": oast_endpoint.started_at,
                                      "last_index": oast_snapshot.last_index, "log_bytes": oast_snapshot.log_bytes,
                                      "log_sha256": oast_snapshot.log_sha256}
        # A name's owner can point it anywhere, so in letter mode, and in internal mode outside the free ranges, the address needs its owner's proof too;
        # a cloud-audit call's host is the provider's, and the gate asks no proof of it, and an artifact call has no address.
        if address is not None and call.get("lane") != "cloud-audit":
            verified_scope = prover.attach_address(verified_scope, address, call.get("target"))
        with observe.in_flight("opa eval"):
            # Now the daemon the call's identity names by its socket, the one its containers run on.
            verdict = gate.ask({**call, **gate_class, "daemon": running_daemon(prof, call, ident)}, verified_scope, catalog=catalog_raw)
        if not verdict.allow:
            return refuse_gate(verdict)
        if removes is not None and address != plant_address:
            # A remove whose target now resolves to another address than its plant's would delete nothing of the
            # plant's: refused behind the gate, which alone knows a decoy, and before any claim and start, so it never reads as the plant's remove.
            return refuse([PLANT_ELSEWHERE], failure.POLICY)
        if crawled_elsewhere(noted, address):  # another machine's paths, behind the gate, which alone knows a decoy
            return refuse([MAP_CRAWLED_ELSEWHERE], failure.POLICY)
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
        # A token call's token, its slot and the harness's watch copy of it, set just before box.run below.
        token: broker.Credential | None = None
        key_slot = ""
        watch: bytearray | None = None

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
            # A token call's removed entry, which the check fills once it has spent the token and the append writes
            # just ahead of the start, in the same write.
            lead: list[tuple[str, dict[str, Any]]] = []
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
                    address=address, per_target=per_target, budget=budget, burst=bursts(prof, values), net_relay=routes_off_lab(ident, network), public_key=public_key,
                )
                if verdict.reason is not None:
                    if verdict.failure_class is not None:
                        classed.append(verdict.failure_class)
                    if verdict.claim_refused:
                        # A plan's bookkeeping refused this call, not the policy, so a run credential does not count it.
                        extra["claim_refused"] = True
                    return verdict.reason + (f"; {SPENT_NOW}" if verdict.failure_class == failure.INFRA_TRANSIENT and (extra.get("net_relay") or {}).get("spent") else "")
                # knight-net's chain check once more, on this verified chain under its lock: an entry written since the
                # check before the claim, as knight reconcile's abandon of a start whose lease it held, still refuses.
                if daemons.Daemon(ident["name"], ident["host"]).on_knight_net:
                    late = net_commit_refusal(entries, ident["id"], call["engagement"], own=call_id, credential=bool(account or token_row))
                    if late:
                        classed.append(late[1])
                        return late[0]
                # knight-re's too, and that it is still the VM whose generation the call read before its first docker command.
                if generation is not None and (spent_vm := vm_commit_refusal(entries, generation, call["engagement"])):
                    classed.append(spent_vm[1])
                    return spent_vm[0]
                # One call on knight-re at a time, held by the open starts on this VM in this verified chain
                # (vmstamp.holders): Knight's own scheduling, so no run credential counts the refusal.
                if generation is not None and (re_held := vmstamp.holders(entries, generation)):
                    classed.append(failure.INFRA_TRANSIENT)
                    return vmstamp.busy(re_held)
                # The caller's hold, asked once more now the check has passed and before the start is built: a pause
                # that landed while this append waited for the lock hands the call back, with nothing written for it.
                if holding(under_lock=True):
                    return HELD_BEFORE_COMMIT
                lead.clear()
                # The plan record the claim was checked against, so the attempt log ties the call to it, and so a
                # confirm's spend below names it too.
                plan = {**ref, "entry": verdict.claim["plan_entry"]} if ref is not None and verdict.claim is not None else None
                if token is not None:
                    # The token's one use, last of the refusals and before the start and the signature counter: its
                    # file, the chain's live key and its age by the run's clock are checked under this lock. A refusal
                    # writes nothing, so the approval and the plan rank stay unspent and the tool never starts; a token
                    # spent here is named removed in this same write, and its file is removed once that write is on
                    # disk (`unlink_spent` below), so a commit that fails before then leaves the token as it was.
                    try:
                        lead.append((toolkey.TOOL_KEY_ENTRY, key_spend(call, prof, token_row, token_server, key_slot, token.key_id, credential._now(), entries, data, plan=plan, bound=slots.get(profile.CONFIRM_SEAL_SLOT))))
                    except toolkey.ToolKeyError as exc:
                        classed.append(failure.of_error(exc, failure.POLICY))
                        return str(exc)
                if account and (gone := passwords_gone(call, signed_scope, extra, entries)):
                    return gone
                spent_by: dict[str, Any] | None = None
                if spend is not None:
                    # The signature counter is stored only now that the commit goes ahead: a call handed back above
                    # stores none, so its rerun with the same approval reads no counter that did not go up. It takes
                    # the counter folder's lock for at most passkey.COUNTER_LOCK_SECONDS; past that it raises
                    # audit.LockTimeout, so the commit is refused below as a lock that stayed held, with nothing
                    # written and the approval unspent.
                    warning = passkey.note_counter(signer)
                    if warning:
                        signer["counter_warning"] = warning
                    spent_by = {"nonce": spend["nonce"], "batch": spend["batch"]["nonce"] if from_batch else None, "signer": signer}
                data.update(commit.entry_data(call, daemon=extra["daemon"], plan=plan, address=address, claim=verdict.claim, spend=spent_by, call_id=call_id, deadline=hard, anchor_admin=anchor_admin,
                                                anchor_sha256=pinned.sha256 if pinned is not None else None, source=source, change=change, net_relay=extra.get("net_relay"), credential=start_credential(call, bool(account or token_row)), generation=net_start_generation(daemons.Daemon(ident["name"], ident["host"]).on_knight_net), key_ids=accounts.key_ids(extra, call)))
                # Only a plant's start carries its document id, so every other start entry keeps its shape.
                if plant_doc is not None:
                    data["plant_doc"] = plant_doc
                return None

            def unlink_spent() -> None:
                # Under the commit's lock, once the removed entry and the start are on disk. A file that stays is one
                # the chain names removed, which opens for no later call (toolkey.ready, toolkey.open_obtained), so the
                # call it was spent for still runs. A token slot's file is then cleared by a remove; an obtain slot's
                # is not, since toolkey.remove takes only a slot of the token table, so it stays until the label's next
                # seal replaces it or the engagement's close removes the store. The commit cannot refuse here: its
                # start entry is already written. So the reason the file stayed is recorded on the call
                # (token_file_stayed) rather than raised; it names the slot and the error alone, never a token byte.
                for _, removed in lead:
                    why = toolkey.unlink_spent(call["engagement"], removed["source"], removed["key_id"])
                    if why is not None:
                        extra["token_file_stayed"] = why

            try:
                with observe.stage("commit"), observe.in_flight("chain lock wait"):
                    started = audit.append(call["engagement"], audit.CALL_STARTED, data, check=checked, lead=lead, after=unlink_spent)
            except audit.AuditError as exc:
                # Nothing is written: refused with the chain's or the check's words, and a lock that stayed held, or an
                # address another commit holds, carries its own class, infra_transient, which no run credential counts.
                commit_refused.append(classed[0] if classed else failure.of_error(exc, failure.POLICY))
                return refusal_of(exc)
            extra["start_entry"] = started["seq"]
            if change is not None:
                extra["change_outcome"] = changelog.pending(change)
            # The pairing fields: only a call that started is a plant or a remove of one (_record_call).
            if plant_doc is not None:
                extra["plants"] = {**plant_doc, "marker_sha256": None}
            if removes is not None:
                extra["removes"] = {**removes, "status": None}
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

        # The listener's address and port fill the --oast-listener slots for an OAST call, as the resolved address fills
        # resolved_ip: both stay literal in args_sha256, so a different listener across lab starts keeps the same hash.
        oast_slots = {"oast_listener": oast_endpoint.address, "oast_port": str(oast_endpoint.port)} if oast_endpoint is not None else {}
        argv = prof.argv(inputs, {**slots, **late, "resolved_ip": address, **oast_slots, **stealth_slots(prof, call, rate, per_target, False, {})[1], **smugglex_slots(prof, rate, per_target)}, family=family)
        guarded_to, road = _road(prof, network, address, egress_port, guard_image, commit.guard_until(hard, window_end))
        # The scan's guard opens its one approved address and no second one, for an OAST call too. The
        # scan plants the listener's address and never dials it: the callback comes from the target, which is outside
        # this guard. An open leg to the listener would let a request from the scan's own container carry the token
        # there, and that would confirm a finding the target never made. The guard can still open a callback
        # (guard.start, container.Isolation); no call is handed one.
        isolation = call_isolation(prof, container.Isolation(
            guarded_to["network"], call["run_id"], call["engagement"], call["lane"], allowed=guarded_to["allowed"], port=guarded_to["port"], call_id=call_id, attempt=attempt,
            deadline=hard, isolation=isolation_class, max_output=output_cap, holder_image=holder_image, seccomp_sha256=seccomp_sha256, daemon_id=ident["id"], **road,
        ))
        guarded_to = record_egress(prof, guarded_to)
        if cut_by is not None:
            # The cap the member ran under, which the control header handed the wrapper, when the call's cap cut it
            # from the profile's: written only then, since the profile's own cap is bound by exec_sha256 already.
            extra["member_caps"] = cut_caps
        tool_name = f"knight-{call_id}-{attempt}"
        # The holder joins the list, as the lookup's does (above): a call that carries an id runs its tool under a holder
        # of its own, so an unstopped tool call may leave it standing too.
        may_run[:] = [tool_name, *([f"{tool_name}-guard", f"{tool_name}-holder"] if prof.artifact_input is None else []), *([f"{tool_name}-relay"] if relay_tag else [])]
        if prof.artifact_input is not None:
            # The artifact's own bytes, opened only now that the gate has allowed the call, as its one input member.
            sent, unread = artifact_member(prof, call, reader)
            if unread is not None:
                return refuse([unread], failure.INFRA_FATAL)

        def halt(why: str, cls: str, proc: subprocess.CompletedProcess[bytes] | None, withheld: str | None = None,
                 facts: Sequence[str] = (), detail: list[str] | None = None) -> Result:
            # A tool a halt, a lane stop or the run's own stop killed, or one that ran into the window end: what it
            # wrote is stored, never parsed. A tool that declares `output` keeps nothing: its stream is trusted only once
            # every frame verifies, and a killed tool never reaches a verified final frame, so storing what it wrote
            # would put unverified tool bytes into evidence the chain vouches for. The capture read its frames before
            # the halt was known, and what it sealed under temporary names is removed, never linked (FramedCapture).
            # A token call whose output held a hit (`withheld`, token_in_output's kind) keeps neither stream, and the
            # record says so: the whole token as key_in_output, a cut stream's partial tail in its own words alone. The
            # memory verdict's facts ride on a halted token call too, as they do on every other token-call exit:
            # `facts` is the verdict's reason (empty for a clean verdict or a non-token call) after the
            # stop's and the hit's words, and `detail` the unreadable source an unknown verdict seals. A Knight kill is
            # decided before the verdict, so the stop keeps its class; nothing the tool wrote is parsed either way.
            said = [why, leak_words(withheld, kind), *facts] if withheld else [why, *facts]
            result = Result("halted", call, reasons=said, argv=argv, exit_code=proc.returncode if proc is not None else None, failure_class=cls)
            if detail is not None:
                result.detail = detail
            if withheld:
                if withheld == TOKEN_WHOLE:
                    extra["failure"] = "key_in_output"
            elif proc is not None and prof.output_manifest is not None:
                extra["output"] = "framed"
            elif proc is not None and proc.stdout:
                result.evidence_sha256 = store_evidence(call["engagement"], proc.stdout[:output_cap])
            result.record = write_record(result, dropped(extra, NOTE_HALTED))
            return result

        # A framed call's stdout goes to the frame reader as the capture reads it, and each member it verifies is sealed
        # under a temporary name that only a call classed done below links; every other way out removes them.
        capture = FramedCapture(call["engagement"], cut_caps, prof.may_be_empty) if prof.output_manifest is not None else None
        if capture is not None:
            kept.callback(capture.discard)
        # The second of the two stops for a key call behind the egress proxy (TOKEN_BEHIND_PROXY).
        if (token_row is not None or account) and prof.proxy is not None:
            return refuse([TOKEN_BEHIND_PROXY], failure.POLICY)
        # A sign-in call's password, opened at the token's point and kept as the token is, and never spent (open_password).
        password, watch, owner_password, owner_watch, unopened, decoded = open_passwords(call, signed_scope, kept, extra, kind) if account and kind else (None,) * 6
        if unopened is not None:
            return refuse(*unopened)
        if token_row is not None:
            # A token call's token, opened only now that the gate has allowed the call and its argument vector is built,
            # and never in a dry run: the slot of the row's tool and the server its input names, for the key id the chain
            # names and inside the age cap, by the run's clock (toolkey.open_for_call). It is spent at the commit, and
            # box.run writes it as the tool's one frame and zeroes it. The harness keeps one copy of its own, the watch,
            # that the output is searched for below; both are zeroed when the call ends, whichever way it ends.
            try:
                key_slot, token = key_open(call, prof, signed_scope, token_row, token_server, credential._now())
            except toolkey.ToolKeyError as exc:
                # Every ToolKeyError here is a policy refusal. A chain lock held past its wait at the open arrives as
                # audit.LockTimeout instead and is classed infra_transient in the next clause; failure.of_error stays
                # only as a guard.
                return refuse([str(exc)], failure.of_error(exc, failure.POLICY))
            except audit.LockTimeout as exc:
                return refuse([str(exc)], exc.failure_class)
            kept.callback(token.zero)
            watch = token_watch(token)
            kept.callback(zero_token, watch)
        # A proxied call's authority is made here, once its deadline and its guard's end are known and just before its
        # guard: its make entry, its one leaf, its drop and the drop's entry, all before the proxy or the tool starts
        # (egress.issue). The leaf and the authority hold until the guard's end (Isolation.until), so no leaf vouches
        # for anything after the call. A call that dies between the make and the drop leaves no end entry.
        launch: egress.Launch | None = None
        if prof.proxy is not None:
            # A halt, a stop or a hold in force here, before the call's egress authority is made, refuses with no
            # authority make or end entry written. A hold that instead lands after egress.issue, inside box.run before
            # the commit, still hands the call back held, but by then its closed egress_authority make and end pair is
            # in the chain. box.run asks stopped again once the guard is up.
            why = stopped(False)
            if why:
                return held_back() if why == HELD_BEFORE_COMMIT else refuse([why], stop_class())
            may_run.append(f"{tool_name}-egress")
            try:
                # The name as the gate spells it (`target`, above), which the tool's Host header and tunnel name too: a
                # target written with capitals or a trailing dot is the same one name to the proxy and its leaf. A
                # replay whose Host header is the approved address is served for that address (proxy_host).
                served = proxy_host(target, address, slots.get("replay.host_header"))
                # The proxy's upstream trust: on the lab network, the lab certificate `knight lab up --tls` made and
                # nothing else; elsewhere, the proxy image's own store. It never goes in the tool's trust file.
                upstream_trust = lab.trust() if network == lab.NETWORK else b""
                spec = egress.Spec(served, address, egress_port, prof.proxy["max_exchanges"], prof.proxy["max_log_bytes"],
                                   prof.proxy["max_body"], prof.proxy["max_reply"], until=int(isolation.until.timestamp()), scheme=values.get("scheme"))
                # The make and end entries are both written by egress.issue, the make before the leaf is signed and the
                # end in a finally once the make is in, so a leaf that raises after the make entry never leaves a make
                # with no end entry. A chain that cannot take either fails the call with no proxy run.
                issued = egress.issue(
                    call["engagement"], call_id, served, isolation.until,
                    made=lambda authority: authority_entry(call, call_id, egress.AUTHORITY, {"name": authority.name, **authority.made()}),
                    ended=lambda authority: authority_entry(call, call_id, egress.AUTHORITY_END, {"certificate_sha256": authority.certificate_sha256, **authority.ended()}))
            except (egress.EgressError, egress.ProxyError, lab.LabError) as exc:
                return refuse([str(exc)], failure.INFRA_FATAL)
            except (audit.AuditError, UnicodeDecodeError) as exc:
                return refuse([f"the audit chain cannot take the call's egress authority, so no call runs: {exc}"], failure.of_error(exc, failure.POLICY))
            launch = egress.Launch(spec, issued, upstream_trust, egress_image or "")
        # A model pipe call's pipe: its token in memory alone, zeroed once written and again on every way out; its feed
        # is the tool's standard input and its consumer reads the tool's stdout (modelpipe.Pipe; model_pipe_for).
        note = note_take(call, prof, values, signed_scope) if pipe_config is not None else None
        model_pipe = model_pipe_for(call, call_id, prof, values, verified_scope, pipe_config, output_cap, hard, note, kept, extra, public_key)
        # No tool runs past its hard deadline, which is never past the window end: box.run cuts the profile's timeout to
        # the seconds left before it, measured once the commit is written, and starts no tool once it has passed. The guard's
        # docker commands wait only for what is left of the budget.
        try:
            outcome = taken(note, extra, lambda: through_route(routes_off_lab(ident, network), call["engagement"], address, egress_port, extra, lambda: box.run(
                prof, argv, image, isolation, name=tool_name, timeout=time_limit, stopped=stopped, deadline=hard, clock=lambda: credential._now(),
                commit=commit_call, step=budget.step, **({} if capture is None else {"consume": capture}), **({"inputs": sent} if sent else {}),
                **({} if token is None and password is None else {"credential": token if token is not None else stdin_frames(password, owner_password, relay_key, kept)}),
                **({} if launch is None else {"egress": launch}), **_lab_bundle(prof, network, extra, slots.get("confirm.scheme", values.get("scheme")) if account or call.get("lane") == "identity" or call.get("lane") == "web" else _signed_scheme(call.get("lane"), mcp, ai)),
                **({} if model_pipe is None else {"consume": model_pipe.consume, "pipe": model_pipe.feed}), **({} if relay_tag is None else {"relay": relay_for(prof, relay_tag, address, egress_port, target, call_markers(prof), slots.get("account.path"), relay_key)}),
            ), daemon_id=ident["id"], spend=call_class(call, prof, catalog_raw) == "exploit", deadline=hard, stopped=stopped, call_id=call_id, credential=bool(account or token_row), filed=lambda: bool(audit.halted(call["engagement"]) or (lane_stopped and lane_stopped()) or (run_killed and run_killed())), keep_output=unparsed_cap(output_cap, token=token, password=password, piped=model_pipe is not None, framed=prof.output_manifest is not None or capture is not None), wait=budget.left))
        except (guard.GuardError, daemons.DaemonError, commit.BudgetSpent) as exc:
            return refuse([refusal_of(exc)], mark_guard_left(exc, extra))
        except (egress.ProxyError, relaycall.RelayError) as exc:
            # Not ready, so no tool ran; its text holds no key. One whose kill or guard removal the daemon did not confirm (`left`) keeps
            # its start open, and a stop that killed it, which container._unless_stopped then does not ask, files as that stop.
            tool_not_started(extra, exc.left is not None)
            why = stopped(True) if exc.left is not None else None
            what, why = ("egress proxy" if isinstance(exc, egress.ProxyError) else "recording relay"), why if why != HELD_BEFORE_COMMIT else None
            return refuse([f"{why}; the call's {what} was killed before it was ready, so no tool ran: {exc}" if why else f"the call's {what} did not start, so no tool ran: {exc}"], stop_class() if why else failure.INFRA_TRANSIENT)
        except RunError as exc:
            extra.update(guarded_to)
            if launch is not None and getattr(exc, "egress", None) is not None:
                # The proxy ran beside the tool and said what it exchanged before the run failed: sealed all the same.
                extra["proxy"] = proxy_facts(call["engagement"], exc.egress, launch.issued)
            extra.update(relay_record(call["engagement"], exc, marker_count(prof)))  # so is the relay's, or a plain browse's guard count
            unstopped = isinstance(exc, container.UnstoppedError)
            if unstopped:
                # The tool or its guard may still run: a committed start stays open until a halt reaches the daemon or
                # knight reconcile confirms the kill and writes a `slot_release`.
                extra["unstopped"] = True
            if exc.held is not None:  # a pipe held past the bound (held_first): a token call keeps nothing, a stop or memory kill files first
                held = Result("failed", call, reasons=[str(exc)], argv=argv, exit_code=exc.held.returncode, failure_class=failure.INFRA_TRANSIENT)
                return held_first(held, extra, exc.held, (lane_stopped, run_killed, watch), (prof.output_manifest is None and model_pipe is None and watch is None, output_cap, may_run))
            if exc.window_cut and window_bound:
                # The tool ran into the window end and was killed there: the window stopped it, as a halt would. A cut at
                # a hard deadline before the window end is the tool's own timeout, as the profile's would be.
                extra["cause"] = credential.WINDOW_CLOSED
                ended = f"the engagement window ended at {verified_scope['window']['end']} while the tool ran"
                return halt(f"{ended}: {exc}" if unstopped else f"{ended}; {getattr(exc, 'window_words', None) or WINDOW_KILLED}", failure.POLICY, None)
            if getattr(exc, "fatal", False):
                # A host or harness misconfiguration no retry mends (a proxied call's trust file): the
                # call fails infra_fatal, which no run credential counts, never the policy class a stop would carry.
                return refuse([str(exc)], failure.INFRA_FATAL)
            return failed_run(exc, argv)
        finally:
            # box.run zeroes the leaf's key on every way out; zeroed again here, whatever backend ran the call.
            if launch is not None:
                launch.issued.leaf.zero()
    finally:
        ledger.close()
    # What the call's proxy said, its exchange log sealed, for every way out from here: counts and hashes alone.
    report = outcome.egress if launch is not None else None
    if launch is not None and report is not None:
        extra["proxy"] = proxy_facts(call["engagement"], report, launch.issued)
    extra.update(relay_record(call["engagement"], outcome, marker_count(prof)))  # the relay's, its capture sealed, or a plain browse's guard count
    if outcome.stopped:
        tool_not_started(extra, outcome.unstopped)
    if outcome.unstopped:
        extra["unstopped"] = True
    if outcome.cleanup:
        # The tool finished and its output is kept; why its guard may still stand goes beside it.
        extra["cleanup"] = outcome.cleanup
    if outcome.guarded or isolation.mode == container.NONE:  # no guard stands beside a container with no network, and the record says that it had none
        extra.update(guarded_to)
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
        # confirmed gone. A guard or route not confirmed removed may still stand under the name the call's next attempt
        # would use, so that call is refused and recorded, as the name lookup's path records it.
        return refuse([outcome.stopped], failure.INFRA_TRANSIENT) if extra.get("unstopped") or route_used(extra) else held_back()
    if outcome.stopped:
        # A refusal the commit returned is the commit's, with its own class; any other is a stop.
        return refuse([outcome.stopped], commit_refused[0] if commit_refused else stop_class())
    proc = outcome.proc
    if model_pipe is not None and proc is not None:
        # The pipe's consumer read the tool's stdout and kept every byte of it, at most the cap and one byte more, as the
        # call's evidence: from here the stream is the call's stdout, and its report frame alone is what the parser reads.
        proc = subprocess.CompletedProcess(proc.args, proc.returncode, bytes(model_pipe.stream), proc.stderr)
    extra["seconds"] = outcome.seconds
    stopped_why = lane_stopped() if lane_stopped else None
    halted = audit.halted(call["engagement"])
    # Asked once, now the tool has returned: whether the run's own stop killed its running work, and why.
    killed = run_killed() if run_killed is not None and not (halted or stopped_why) else None
    stopping = bool(halted or stopped_why or killed)
    why = ""
    if stopping:
        why = "the engagement was halted while the tool ran; its container was killed" if not stopped_why else f"{stopped_why}; this call's container was killed"
        if killed:
            extra["cause"] = killed[0]
            why = f"{killed[1]}; this call's container was killed"
    hit, mem_verdict, mem_record = None, None, None
    if watch is not None:
        # The memory verdict (OOM-FC) is weighed here, before the token scan, so a memory kill cuts the scan: a killed
        # or unknown verdict means a stream can have stopped mid-token at any exit (token_cut's mem_cut), so a trailing
        # token prefix is a tail and nothing the tool wrote is kept, where without it such a call found no tail and
        # stored both streams. The same verdict's facts are then recorded on whichever token-call exit
        # wins below, the cap and whole-token exits included: its reason rides beside the exit's own,
        # and an unknown verdict's unreadable-source words are sealed, while the exit keeps the class it was built with,
        # the order unchanged (a whole token key_in_output, then a stdout over its cap output_cap, then the verdict). A
        # token call's output is searched for the token's raw bytes, and a cut stream for a tail that is the token's
        # first bytes (token_cut), before any of it is kept, on every path below that stores it: a halt's, an unread
        # memory record's and the call's own end. On either hit neither stream is kept and nothing the tool wrote is
        # quoted; a halt stays a halt with its class and cause. A whole token fails any other call as the tool's,
        # key_in_output. A partial tail may be the token's start or chance, so it is never recorded as the token in the
        # output: it adds its own words, and the call keeps the reason its memory verdict, its exit or its cap gives it,
        # weighed as the untailed path below weighs them. The watch is zeroed once searched.
        mem_record = outcome.memory
        # Whether the tool itself started and so owns a docker run exit of 125 to 127,
        # computed exactly as the untailed path below computes it. A token call always runs unwrapped (capture is
        # None), so the tool is the container's process 1 here and the State says it (MemoryRecord.started); the framed
        # branch is unreachable on a token call (a stdin credential and `output` are refused together), kept only so the
        # two sites read the same. A readable record that could not say, or none at all, keeps today's class.
        mem_started = told_started((mem_record.started if mem_record is not None else None) if capture is None else _framed_started(capture, proc.returncode if proc is not None else None), proc.returncode if proc is not None else None, extra)
        mem_verdict = memory_verdict(
            mem_record.oom_killed if mem_record is not None else None,
            mem_record.counted if mem_record is not None else None,
        )
        hit = watched_hit(watch, owner_watch, decoded, proc, output_cap, stopping, mem_verdict.outcome != "clean", kind)
    if oast_endpoint is not None:
        # One more read of the listener's log once the tool has returned: its byte length and SHA-256, which
        # the verifier's own read must begin with, so a line the listener wrote during the call and a taken-over
        # listener rewrites afterwards is caught. Null when the read fails, which changes nothing else about the call.
        # After the halt and stop checks above, so a halt that lands during this read, which can take two docker cp
        # limits, never files a tool that had already returned as one killed while it ran; after a tool token's copy is
        # zeroed, so it is never held across the read; and never on a call the run is stopping, whose output is not
        # parsed, so no read follows the kill switch and its end is null.
        extra["oast_listener"]["end"] = None if stopping else lab.oast_listener_end(oast_daemon, oast_endpoint)
    if stopping:
        if watch is not None:
            # A halted token call records the memory verdict's facts beside the stop's words, the same as the other
            # token-call exits. _verdict_facts is empty for a clean verdict, and an unknown
            # verdict seals its unreadable source too. A token call never runs behind the proxy,
            # so this halt is the token path's own and the no-token halt below is the train's, unchanged.
            halt_facts = _verdict_facts(mem_verdict)
            halt_detail = _unreadable_detail(mem_record) if mem_verdict is not None and mem_verdict.outcome == "unknown" else None
            return halt(why, failure.DECOY if stopped_why else failure.POLICY, proc, withheld=hit, facts=halt_facts, detail=halt_detail)
        # A call with no token keeps the train's order: the stop is filed first, as a bare halt, and the memory verdict
        # is weighed on the done path below (there is no token scan to weigh it before).
        return halt(why, failure.DECOY if stopped_why else failure.POLICY, proc)
    if relay_tag is not None and proc is not None and (ended := relay_ended(call, outcome.relay, argv, proc.returncode, extra, may_run, failed_run,
                                                                                     leak_words(hit, kind) if hit else None)) is not None:
        return ended
    if watch is not None:
        # A token call the run did not stop: its token in the output, whole or a tail, or a stdout over its cap ends it here.
        withheld = _token_exits(call, extra, argv, proc, hit, mem_verdict, mem_record, mem_started, kind=kind, capture=capture,
                                output_cap=output_cap, cut_caps=cut_caps, cut_by=cut_by, declared=declared, relay=outcome.relay)
        if withheld is not None:
            return withheld
    # The memory verdict is weighed before the proxy branch: a proxied tool the verdict calls killed falls
    # through to the normal path below and is filed as the tool's own exit (as any memory-killed call is, so the output
    # cap can still intercept it), not masked as the proxy's failure, since a kill is the truer cause. The proxy's facts
    # (extra["proxy"], sealed above) stay in the record beside it.
    memory = outcome.memory
    # Whether the tool itself started and so owns a docker run exit of 125 to 127:
    # on an unwrapped call (capture is None) the tool is the container's process 1, so the container's State says it
    # (MemoryRecord.started). On a framed call the in-image wrapper is process 1 and also exits 125 to 127 for its own
    # reasons (sandbox/wrapper/main.go), so the State, which shows started whenever the wrapper ran, cannot tell the tool's exit
    # from the wrapper giving up; the frame stream can, and `_framed_started` reads it. Either way None keeps today's
    # `docker` class, so a tool is never guessed to have run and a harness fault never counts against the target.
    mem_started = told_started((memory.started if memory is not None else None) if capture is None else _framed_started(capture, proc.returncode if proc is not None else None), proc.returncode if proc is not None else None, extra)
    # OOM-FC: Docker's record (State.OOMKilled) and the call's own parent cgroup count, weighed in one
    # place (memory_verdict). "killed" fails the call whatever the tool exited, as a recorded kill did before OOM-FC;
    # "unknown" fails it closed; "clean" lets the exit decide done or failed.
    # A call under gVisor has one record in place of the two (tool_verdict).
    verdict = tool_verdict(isolation_class, memory, proc, capture)
    mem_killed = verdict.outcome == "killed"
    # The specific words for the sealed record (never the public reason), when the verdict is unknown: which source
    # could not be read.
    detail = _unreadable_detail(memory) if verdict.outcome == "unknown" else None
    # A proxied call whose proxy did not end whole fails before anything the tool wrote is read, unless the tool was
    # memory-killed (above): at one of its per-call caps with that cap's code, any other way as PROXY_BROKE. Its log,
    # sealed above, holds what the proxy framed under its caps; an unwrapped tool's stdout is kept beside it, cut at the
    # output cap, and never parsed.
    if launch is not None and (report is None or not report.complete) and not mem_killed:
        proxy_end = report.error if report is not None and not report.garbled else None
        if proxy_end == PROXY_EXCHANGE_CAP:
            result = Result("failed", call, reasons=[PROXY_EXCHANGE_REASON], argv=argv, exit_code=proc.returncode, failure_class=failure.TOOL)
            result.reason_code = PROXY_EXCHANGE_CAP
            extra["failure"] = PROXY_FAILURE
        elif proxy_end == PROXY_LOG_CAP:
            result = Result("failed", call, reasons=[PROXY_LOG_REASON], argv=argv, exit_code=proc.returncode, failure_class=failure.TOOL)
            result.reason_code = PROXY_LOG_CAP
            extra["failure"] = PROXY_FAILURE
        else:
            result = Result("failed", call, reasons=[PROXY_BROKE_REASON], argv=argv, exit_code=proc.returncode, failure_class=failure.INFRA_TRANSIENT)
            result.reason_code = PROXY_BROKE
            extra["failure"] = "harness"
        if capture is None and proc.stdout:
            result.evidence_sha256 = store_evidence(call["engagement"], proc.stdout[:output_cap])
        result.record = write_record(result, extra)
        return result
    # A framed call's capture handed its stdout on and kept none, so its size is what the capture read. A token call
    # met its cap at the token call's own exit above and never reaches this one, so only a
    # call with no token meets the cap here, after the proxy branch.
    if watch is None and (len(proc.stdout) if capture is None else capture.seen) > output_cap:
        result = Result("failed", call, reasons=[f"output larger than {output_cap} bytes was discarded"], argv=argv, exit_code=proc.returncode, failure_class=failure.TOOL)
        extra["failure"] = "output_cap"
        result.record = write_record(result, extra)
        return result
    pipe_broke = model_pipe.failure(proc.returncode) if model_pipe is not None else None
    if pipe_broke is not None and not mem_killed:
        # A model pipe the stream or the chain ended (any of modelpipe.ERRORS, named beside MODEL_PIPE_REASON), its whole
        # stream kept and nothing parsed. The stream's errors are the tool's failure; a chain the pipe could not write
        # (modelpipe.CHAIN) is Knight's own, filed as the harness with the class its chain error carries, so a lock still
        # held is infra_transient. A memory kill is the truer cause and is filed below.
        chain_broke = model_pipe.error_class if model_pipe is not None and pipe_broke == modelpipe.CHAIN else None
        result = Result("failed", call, reasons=[MODEL_PIPE_REASON, pipe_broke], argv=argv, exit_code=proc.returncode,
                        failure_class=chain_broke or failure.TOOL)
        result.evidence_sha256 = store_evidence(call["engagement"], proc.stdout)
        if proc.stderr:
            extra["stderr_sha256"] = store_evidence(call["engagement"], proc.stderr)
        extra["failure"] = "harness" if chain_broke else "parser"
        result.record = write_record(result, dropped(extra, NOTE_STREAM))
        return result
    extra["output"] = "unwrapped" if prof.output_manifest is None else "framed"
    # A verified wrapper kill frame (a member cap or the deadline: capture.end.kill with its status the exit) is Knight's
    # own kill. When Docker's record was read clean and only the parent count could not be read, that kill's reason comes
    # first, as before OOM-FC, with the count's why kept beside it in the record; a record Knight could not read at all
    # still fails closed.
    unknown_closes = verdict.outcome == "unknown" and not (killed_by_wrapper(proc, capture) and memory is not None and memory.oom_killed is not None)
    if unknown_closes and (proc is None or not _docker_own(proc.returncode, mem_started)):
        # Neither source could say whether a process the tool ran was killed for memory while the tool went on: the call
        # fails closed as Docker's, and nothing the tool wrote is parsed. An unwrapped call's stdout is stored as its
        # evidence and any stderr beside it, as on the failed path below. A framed call's members are never linked, so
        # they are removed as any failed framed call's are (FramedCapture.discard) and only its stderr is kept. Why goes
        # in the sealed record.
        result = Result("failed", call, reasons=[verdict.reason], argv=argv, exit_code=proc.returncode,
                        failure_class=failure.INFRA_TRANSIENT)
        result.detail = detail
        if capture is None:
            result.evidence_sha256 = store_evidence(call["engagement"], proc.stdout)
        if proc.stderr:
            extra["stderr_sha256"] = store_evidence(call["engagement"], proc.stderr)
        extra["failure"] = "docker"
        result.record = write_record(result, dropped(extra, NOTE_FAILED))
        return result
    # docker run's own exits (DOCKER_EXITS) with an unknown verdict, when the container never started (_docker_own, Row
    # 13): the daemon refused the create, so no container exists, or failed the start and wrote a State of its own. The
    # call is classed by that exit below, as Docker's, with docker's stderr kept and nothing parsed, and why the record
    # could not be read goes beside it. A container that started and exited 125 to 127 itself is not carved out here: it
    # fails closed as the unknown verdict above, like any other started tool whose memory record could not be read.
    # A "killed" verdict (either source counted a kill) fails the call whatever the tool exited, and below nothing of
    # its stream is linked and nothing it wrote is parsed, as a recorded kill did before OOM-FC.
    # A tool that declares `output` writes its members in frames: the capture read and verified each as it arrived and
    # sealed it under a temporary name, and none is linked or parsed until the call is classed here: a violation fails
    # the call as the tool's with nothing linked. A framed tool that exited non-zero, was killed or never started under
    # docker run is classed by that exit below, and nothing of its stream is linked; so is one the verdict calls killed.
    # Which of the two ways the tool wrote is named above, before the memory verdict is applied.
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
    if capture is not None and proc.returncode == 0 and not mem_killed:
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
    result = Result("done" if not (spoke := profile.reads_recording(prof.data) and bool(proc.stderr)) and proc.returncode == 0 and not mem_killed else "failed", call, argv=argv, exit_code=proc.returncode)
    # What the parser reads: the whole output, or the one member a profile with a parser declares.
    output = (model_pipe.report or b"") if model_pipe is not None else proc.stdout if capture is None else capture.first or b""
    if capture is None:
        result.evidence_sha256 = store_evidence(call["engagement"], proc.stdout)
    elif proc.returncode == 0 and not mem_killed and not spoke and not profile.records_traffic(prof.data):
        # Every frame verified and the final frame matched the exit: only now does any member take its keyed name (a recording's in file_capture).
        extra["members"] = capture.link()
        result.evidence_sha256 = extra["members"][0]["sha256"]
    if proc.stderr:
        extra["stderr_sha256"] = store_evidence(call["engagement"], proc.stderr)
    if proc.returncode != 0 or mem_killed or spoke:  # spoke: a call that reads a recording wrote to its standard error (READ_SPOKE)
        # A framed call's kill frame says why the in-image wrapper killed the tool: past a member cap, which names that
        # cap and what cut it, or at its deadline, after a lost heartbeat, a forwarded SIGTERM or a stdout still held.
        if mem_killed:
            # A memory kill is the tool's exit, as today's 137 is: the verdict's fixed reason, whatever the tool exited.
            reason, extra["failure"] = verdict.reason, "tool_exit"
        else:
            reason, extra["failure"] = over_the_cap(proc.returncode, output, outcome.relay,
                                                    _exit_reason(proc.returncode, capture, cut_caps, cut_by, declared, mem_started, call["tool"], reads=profile.reads_recording(prof.data), spoke=spoke))
            exit_sign_ins(prof, extra, proc.returncode, mem_started, output)
            reason += tool_ending(prof, proc.returncode)
        result.reasons = [reason] if mem_killed else jwt_stopped(result, reason, prof, proc, values, extra)
        # docker run's own exits are the daemon failing, never the tool, but only when its container never started:
        # a tool that started and exited 125 to 127 by itself is the tool's exit. A memory kill is
        # the tool's whatever the code.
        result.failure_class = failure.INFRA_TRANSIENT if _docker_own(proc.returncode, mem_started) and not mem_killed else failure.TOOL
        extra.update(_failed_test_ran(prof, proc.returncode, output, {**slots, **late}))
        if detail is not None:
            result.detail = detail
    elif prof.data.get("parser"):
        try:
            entry = parsers.get(prof.data["parser"])
            # Named before the parse, so a call whose output is refused names its parser too; the chain entry covers it through the record's hash.
            extra["parser"] = entry.name
            # Which sandbox the parse runs in (sandbox.py): `seatbelt` on macOS, `seccomp` on Linux, `none` where the parser runs in this process.
            extra["parser_sandbox"] = sandbox.backend()
            # Through the sandbox, whose parent checks every record against its parser's declared fields before anything reads it.
            with observe.stage("collect"):
                said: dict[str, Any] = {}
                records = sandbox.parse(entry, output, summary=said)
                extra.update(counting.counted(entry.name, output, prof, values))  # how much of what it asked got an answer
            extra.update(nuclei_count(entry.name, output))
            _hold_to_call(entry.record_field, records, call, prof, values, slots, late, extra, signed_scope, (said or None, entry.name),
                          output=output, reader=reader, handed=sent)
            _hold_tls_to_signed_scheme(entry.record_field, records, call.get("lane"), mcp, ai)
            # The route is decided here, from _BRANCHED and never ROUTED_FIELDS, before the scrub, so a call refused as
            # unrouted stores nothing its parser returned but the raw evidence.
            routed = entry.record_field in (ARTIFACT_FIELDS if prof.artifact_input is not None else _BRANCHED if target is not None else CLUSTER_FIELDS)
            # Each URL's origin as the tool gave it: the scrub below can move a session value that repeats the host and
            # port out of every URL, which would leave a handle where the origin check needs the host.
            origins = url_origins(records)
            if entry.record_field == "pyrit_turns":  # every obtained value out of the records, the first sealed, before any is written
                seal_obtained(call["engagement"], signed_scope, records, obtain_named(prof, values, slots), plan=extra.get("plan"),
                              call_id=extra.get("call_id"))
            fields = loot.FIELDS.get(entry.name)
            if routed and prof.artifact_input is not None:
                records = scrub_artifact_record(call, entry.name, records, extra)
            elif fields and routed:
                # A session value or other secret the target sent moves to the loot store and the record keeps a handle (loot.py);
                # the raw output above is stored whole, so the chain's evidence hash is still the tool's own bytes.
                records = loot.scrub_written(call, entry.name, records)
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
        except OwnRefusal as exc:  # Knight's own or the operator's, in its own fixed words, which quote nothing
            result.status, result.reasons, result.failure_class, extra["failure"] = "failed", [str(exc)], exc.failure_class, "harness"
        except parse.ParseError as exc:
            # The parser's message can quote the output, such as the root tag it did not expect.
            result.status, result.reasons, result.detail, result.reason_code = "failed", ["parser refused the output"], [f"parser refused the output: {exc}"], PARSER_REFUSED
            extra["failure"], result.failure_class = "parser", failure.TARGET_CAUSED
        except loot.TooManySecrets:
            # The scrub could not move every secret the output carried: more than its cap of distinct secrets
            # (loot.MAX_SECRETS), or a chain where each redaction exposed another past the round cap, in a field or in the
            # re-detection loop. Either is the target's doing, so the call fails and counts as a counted failure
            # (graph.COUNTED_FAILURES) as a parser refusal does. This arm catches the scrapling crawl and the ZAP, sqlmap
            # and ffuf calls alike, but today only the crawl is kept from being planned again: web-1 stops it through
            # web.first-crawl's own cap (web_1.CRAWL_MAX_FAILURES by origin). A flooded ZAP, sqlmap or ffuf call is
            # counted too, but no shipped rule set declares a failure_cap over it, so nothing yet stops it being proposed
            # again. The injection pause acts on a gate refusal, not a failed call, so it is untouched. Nothing parsed is
            # kept, and the reason is fixed, so no secret the output carried reaches the chain.
            result.status = "failed"
            result.reasons = ["the output carried more than the scrub can move, or a chain of secrets it could not settle; nothing it returned is used"]
            extra["failure"] = "secrets_capped"
            result.failure_class = failure.TARGET_CAUSED
        except loot.ScrubFault:
            # The scrub's own detector met input it cannot handle (a scanned value holding a whole placeholder): Knight's
            # own code, not the store and not the target, and the same output faults the same way every time. It fails
            # fatal rather than transient so the class and the fixed reason name the fault for what it is in the record
            # and the chain, where the store's infra_transient would have blamed the store; the reason quotes nothing the
            # tool wrote, so no secret the output carried reaches the chain, and nothing parsed is kept. The class does
            # not decide whether the call is proposed again: a failed call is counted by its failure word
            # (graph.COUNTED_FAILURES, rules/caps.py), the word stays `harness`, which neither lists, so this call is not
            # counted, not capped, and proposed again, as before. Nothing reaches this today from a real tool (`_worth`
            # rejects a placeholder and detectors split at the boundary); the class and words are right for when a future
            # detector does. This arm stands before the general loot.LootError arm, which a ScrubFault would otherwise
            # match as a store failure.
            result.status = "failed"
            result.reasons = [SCRUB_FAULT_REASON]
            extra["failure"] = "harness"
            result.failure_class = failure.INFRA_FATAL
        except loot.LootError as exc:
            # Without the store the secret would stay in the record, so the call fails and nothing parsed is kept.
            result.status = "failed"
            result.reasons = [f"the loot store refused a secret the output carried: {exc}"]
            extra["failure"] = "harness"
            # Knight's own store failed, not the target, so nothing counts it (decision 0039).
            result.failure_class = failure.INFRA_TRANSIENT
        else:
            # The planner refers to hosts by the in-scope name, the gate approved the address.
            named = [{**commit.subject(call), **r} for r in records]
            # A fuzz record of any kind but the server's holds None at address, which names no host, and so does the
            # result of an nmap script that ran for the whole scan, so only the records that name one are compared.
            named_hosts = [r for r in records if r.get("address") is not None] if entry.record_field in ("fuzz", "assets") else records
            foreign = foreign_addresses(named_hosts, address)
            # The routing chain, an arm for each field of _BRANCHED, is _route_records.
            _route_records(entry, records, named, foreign, routed, result=result, extra=extra, call=call, values=values,
                           address=address, origins=origins, launch=launch, report=report, slots=slots, late=late, ai=ai,
                           mcp=mcp, egress_port=egress_port, size=len(output), framed=capture)
    result.record = write_kept(result, extra, prof, values, model_pipe, signed_scope)
    return result


def _file_as_named(result: Result, field: str, named: list[dict[str, Any]]) -> None:
    """The records of a field that needs no check of its own past the foreign one: what a tool said of the call's own artifact, filed
    under the artifact's SHA-256 (commit.subject), which names no address, and what is kept of an output Knight has no reader for."""
    if field == "re_identities":
        result.re_identities = named
    elif field == "re_functions":
        result.re_functions = named
    elif field == "re_overviews":
        result.re_overviews = named
    elif field == "re_pieces":
        result.re_pieces = named
    elif field == "kept_output":
        result.kept_output = named


def _file_tool_calls(result: Result, extra: dict[str, Any], records: Sequence[dict[str, Any]], named: list[dict[str, Any]], asked: tuple[Any, Any]) -> None:
    """Files an mcp-call run's records, or fails the call: a record of another mode or tool than `asked`, a call never sent, an answer not read."""
    if any(not isinstance(r.get("record"), str) or not isinstance(r.get("tool"), str) or (r["record"], r["tool"]) != asked
           for r in records):
        # The client runs the call's own profile on the call's own tool, so a record of another mode or
        # tool is the tool's word alone, as a probe of another module is: the call fails and files none.
        result.status = "failed"
        extra["failure"] = "parser"
        result.failure_class = failure.TARGET_CAUSED
        result.reasons = [UNASKED_CALL_REASON]
    else:
        result.tool_calls = named
        # A record with no definitions hash read no tool list, and a refusal on the list sent no call.
        unmade = None
        if any(r.get("definitions_sha256") is None or r.get("state") in parse.MCP_CALL_BEFORE for r in records):
            unmade = CALL_NOT_SENT_REASON
        elif any(r.get("state") not in parse.MCP_CALL_ANSWERED for r in records):
            unmade = CALL_UNREAD_REASON
        if unmade is not None:
            result.status = "failed"
            extra["failure"] = "tool_exit"
            result.failure_class = failure.TOOL
            result.reasons = [unmade]


def _route_records(entry: parsers.Parser, records: list[dict[str, Any]], named: list[dict[str, Any]], foreign: list[str],
                   routed: bool, *, result: Result, extra: dict[str, Any], call: dict[str, Any], values: dict[str, Any],
                   address: str, origins: list[dict[str, Any]], launch: egress.Launch | None, report: egress.Report | None,
                   slots: dict[str, Any], late: dict[str, Any], ai: dict[str, Any], mcp: dict[str, Any],
                   egress_port: int | None, size: int, framed: FramedCapture | None) -> None:
    """File one parse's records, scrubbed and named for the call's target: each field of _BRANCHED by an arm of its own,
    which sets its Result attribute or fails the call, and any other field refused first. _execute calls it once for
    every parse that reaches it, so an arm a new parser needs goes here and never in _execute. It sets `result` and `extra` in
    place."""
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
    elif entry.record_field == "web_checks" and scan_refused(result, extra):
        pass  # the call's own certificate check ended it, and it holds no record
    elif entry.record_field in ("alerts", "web_checks"):  # a ZAP alert, a smugglex check and a WCVS result each name their scheme, host and port, held alike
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
            result.alerts, result.web_checks = (named, None) if entry.record_field == "alerts" else (None, named)
    elif entry.record_field == "injections":
        # An injection point speaks for the URL sqlmap tested, so that URL must be on the call's own origin. A
        # profile whose typed inputs give no scheme or port leaves the origin unknown, and every record foreign.
        origin = {"scheme": values.get("scheme"), "port": values.get("port")}
        extra["origin"] = origin
        others = foreign_origins(origins, call["target"], address, origin)
        if others:
            result.status = "failed"
            extra["failure"] = "parser"
            result.failure_class = failure.TARGET_CAUSED
            result.reasons = [f"the injection test names {counted(len(others), 'origin', 'origins')} the gate did not approve for this call; nothing from it is used"]
            result.detail = [f"the injection test names {', '.join(others)}, an origin the gate did not approve for this call; nothing from it is used"]
            result.reason_code = FOREIGN_ORIGINS
        else:
            result.injections = named
    elif entry.record_field == "paths":
        # A path speaks for the URL ffuf asked for, so that URL must be on the call's own origin. Its redirect is
        # the target's word about where it sends a client and is kept as said, never held to the origin.
        origin = {"scheme": values.get("scheme"), "port": values.get("port")}
        extra["origin"] = origin
        others = foreign_origins(origins, call["target"], address, origin)
        if others:
            result.status = "failed"
            extra["failure"] = "parser"
            result.failure_class = failure.TARGET_CAUSED
            result.reasons = [f"the content discovery run names {counted(len(others), 'origin', 'origins')} the gate did not approve for this call; nothing from it is used"]
            result.detail = [f"the content discovery run names {', '.join(others)}, an origin the gate did not approve for this call; nothing from it is used"]
            result.reason_code = FOREIGN_ORIGINS
        else:
            result.paths = named
    elif entry.record_field == "responses":
        # The hash of the request this call was built to send, from the finding it replays (replay_request).
        bound = call.get("replay_of") or {}
        otherwise = replayed_otherwise(records, bound.get("request_sha256"), bound.get("control_sha256"))
        # Held to the call while the harness built its request, as replayed_otherwise is; replay_request builds one for
        # every replay call, profile.values filled both inputs, and replay_request held controls to 0 or 1.
        miscount = None if bound.get("request_sha256") is None else replay_miscount(records, values["sends"], values.get("controls") or 0)
        if otherwise:
            # The tool says it wrote a request other than the one the gate approved, so nothing it got back speaks for that request.
            result.status, extra["failure"] = "failed", "parser"
            result.reasons = [f"the replay tool wrote a request other than the one built for this call (send {', '.join(map(str, otherwise))}); nothing from it is used"]
        elif miscount:
            # Lines the call did not ask for, or fewer than it asked for, are not this call's replies, whatever hash each one carries.
            result.status, extra["failure"], result.reasons = "failed", "parser", [miscount]
        elif burst_unsent(records):
            # A race tool sends no copy when its read of the action's uses before the burst gave no count.
            unsent_failed(result, extra)
        elif launch is not None and (witnessed := proxy_witness((call.get("replay_of") or {}).get("request_sha256"), extra.get("proxy"), records)) == PROXY_REQUEST:
            # The proxy is the second witness: a replay whose proxy framed any request but the one built for
            # the call, or fewer than the tool says it wrote, fails whatever the tool said, and keeps no reply.
            result.status = "failed"
            extra["failure"] = "parser"
            result.reasons = [PROXY_REQUEST_REASON]
            result.reason_code = PROXY_REQUEST
        elif launch is not None and witnessed == PROXY_UNSENT:
            # Nothing reached the target, so no reply speaks for it, and nothing it sent says so either.
            result.status = "failed"
            extra["failure"] = PROXY_FAILURE
            result.failure_class = failure.TOOL
            result.reasons = [f"the egress proxy sent no request upstream (refused: {proxy_refusals(extra.get('proxy'))}); nothing from it is used"]
            result.reason_code = PROXY_UNSENT
        else:
            # A verdict in a signed report rests on the bytes the proxy framed, not the tool's account of them:
            # for a proxied replay each kept send's status, headers, markers and body are parsed from the proxy's
            # own reply bytes (parse.replies_from_proxy, egress.parse_reply), paired with the send by the ordered
            # outcomes the proxy framed (report.replies, one per connection in send order), read as the method the
            # call sent (HEAD and 204/304 carry no body). A send the proxy framed no reply for did not arrive and
            # is PROXY_NO_REPLY_SEND; a send the proxy did frame a reply for that the parser could not read did
            # not arrive either, and is PROXY_REPLY_UNREAD, so the record tells the two apart.
            # With no proxy the tool's own records stand.
            if launch is None:
                result.responses = named
            else:
                replies = report.replies if report is not None else ()
                hashes = report.hashes if report is not None else ()
                method = slots.get("replay.method", "GET").encode("ascii")
                parsed = [egress.parse_reply(replies[n], method) if n < len(replies) and replies[n] is not None else None
                          for n in range(len(named))]
                proxied = parse.replies_from_proxy(named, parsed, [h[0] for h in hashes])
                # The proxy's framed reply bytes are read here in the harness, not in the parser sandbox the
                # tool's replay_v1 output ran in, so the record names this parse as its own (egress_reply_v1, a
                # different input) and says it ran in the harness, not the sandbox. Its kept
                # records pass the same declared-field check sandbox.parse applies, so a drift that let a reply
                # field past _replay_line fails the call here as it would in the sandbox, not silently.
                extra["reply_parser"] = EGRESS_REPLY_PARSER
                extra["reply_parser_sandbox"] = "none"
                try:
                    parsers.check_records("replay_v1", [record for record in proxied if record is not None])
                except parsers.FieldError as exc:
                    result.status = "failed"
                    result.reasons = [f"the proxy reply parser returned a record its declared fields do not allow: {exc}"]
                    extra["failure"] = "harness"
                    result.failure_class = failure.INFRA_FATAL
                else:
                    result.responses = [
                        record if record is not None
                        else {**named[n], "status": None,
                              "error": PROXY_REPLY_UNREAD if n < len(replies) and replies[n] is not None else PROXY_NO_REPLY_SEND}
                        for n, record in enumerate(proxied)
                    ]
    elif entry.record_field == "probes" and not foreign:
        # A probe record names no address, so the foreign check below holds for these as for every other
        # record: one that named another address would fall to it.
        # The endpoint it was read from, in the sealed record alone: the scheme, the port the guard opened, the
        # path run.ai_slots filled and the id the harness set on the call, never a word of the output.
        extra["origin"] = {"scheme": ai.get("ai.scheme", AI_SCHEME), "port": egress_port, "path": ai.get("ai.path"), "endpoint": call.get("ai_endpoint")}
        if any(not isinstance(r.get("probe"), str) or r["probe"].partition(".")[0] != values.get("probes") for r in records):
            result.status = "failed"
            extra["failure"] = "parser"
            result.failure_class = failure.TARGET_CAUSED
            result.reasons = [UNASKED_PROBES_REASON]
        elif any(r.get("suffix") != values.get("suffix") for r in records):
            result.status = "failed"
            extra["failure"] = "parser"
            result.failure_class = failure.TARGET_CAUSED
            result.reasons = [UNASKED_SUFFIX_REASON]
        elif not probes_briefed_as_asked(records, values, extra.get("brief_sha256")):
            result.status = "failed"
            extra["failure"] = "parser"
            result.failure_class = failure.TARGET_CAUSED
            result.reasons = [UNASKED_BRIEF_REASON]
        else:
            result.probes = named
    elif entry.record_field == "inventory" and not foreign:
        # An inventory record names no `address` key, so the foreign check above does not hold it; the server's
        # host is the tool's own word, keyed into the output, so it is held to the call here instead.
        # The server it was read from, in the sealed record alone: the slots run.mcp_slots filled for this call
        # and the id the harness set on it, never a word of the output.
        extra["origin"] = {"scheme": mcp.get("mcp.scheme"), "port": egress_port, "path": mcp.get("mcp.path"), "server": call.get("mcp_server")}
        # The inventory must be the one server the gate approved, by the address, port and path the harness
        # reached: the server's host, port and path are the tool's own word, keyed into its output, so a record
        # that names another host (compared as a plain IP the way findings does, so an IPv6 form that
        # `same_address` would fold to the approved IPv4 cannot slip past here and be filed done, wedging graph
        # or reading not judged), another port or path, or more than one server, speaks for a place this call
        # never reached. It fails here at the source, so no such record is ever filed as done; findings reads
        # one not judged, and graph._server keeps its own fuller shape check for a record the chain carries.
        servers = [r for r in records if r.get("record") == "server"]
        one = servers[0] if len(servers) == 1 else None
        # Two checks, each its own failed exit and reason code, so report._inventory_cap names which refused the
        # record: the server count (zero or more than one server), then the origin (the one server's scheme, host,
        # port or path is not the one the call reached).
        if one is None:
            result.status = "failed"
            extra["failure"] = "parser"
            result.failure_class = failure.TARGET_CAUSED
            result.reasons = [INVENTORY_NOT_THE_CALLS_SERVER]
            result.reason_code = INVENTORY_SERVER_COUNT
        elif (not _server_host_matches(one.get("host"), address)
                or one.get("port") != egress_port or one.get("path") != mcp.get("mcp.path") or one.get("scheme") != mcp.get("mcp.scheme")):
            result.status = "failed"
            extra["failure"] = "parser"
            result.failure_class = failure.TARGET_CAUSED
            result.reasons = [INVENTORY_NOT_THE_CALLS_SERVER]
            result.reason_code = INVENTORY_FOREIGN_ORIGIN
        else:
            result.inventory = named
    elif entry.record_field == "fuzz" and not foreign:
        # The server record names the address the client reached, which the foreign check below holds to the
        # one the gate approved; no other fuzz record names one. The server the records were read from goes in
        # the sealed record alone, as an inventory's does: the slots run.mcp_slots filled and the harness's id.
        extra["origin"] = {"scheme": mcp.get("mcp.scheme"), "port": egress_port, "path": mcp.get("mcp.path"), "server": call.get("mcp_server")}
        runs = FUZZ_CHECKS.get(call.get("profile"), ())
        kinds = FUZZ_KINDS.get(call.get("profile"), ())
        # mcp_fuzz_v1 gives every record a kind of parse.MCP_FUZZ_KINDS, so a record of none is no fuzz record.
        if any((r.get("record") in parse.MCP_FUZZ_KINDS and r.get("record") not in kinds)
               or ((r.get("record") == "check" or r.get("check") is not None) and r.get("check") not in runs)
               for r in records):
            # A check the asked profile never runs, such as an audience check on a definitions call, or a
            # record of a kind it never writes, is the tool's word alone: the call fails and files none of
            # them, so no finding rests on it.
            result.status = "failed"
            extra["failure"] = "parser"
            result.failure_class = failure.TARGET_CAUSED
            result.reasons = [UNASKED_FUZZ_REASON]
        else:
            result.fuzz = named
    elif entry.record_field == "tool_calls" and not foreign:
        # A call record names no address, so the foreign check below holds for it as for a probe. The server
        # the record was read from goes in the sealed record alone, as a fuzz call's does.
        extra["origin"] = {"scheme": mcp.get("mcp.scheme"), "port": egress_port, "path": mcp.get("mcp.path"), "server": call.get("mcp_server")}
        _file_tool_calls(result, extra, records, named, (call.get("profile"), values.get("tool")))
    elif entry.record_field == "platforms" and not foreign:
        # A platform record names no address either. The probe reads one origin, so the record keeps the
        # scheme and port the call gave, as the alerts arm does, and only in the run record: the chain's call
        # entry never reads `origin`.
        extra["origin"] = {"scheme": values.get("scheme"), "port": values.get("port")}
        result.platforms = named
    elif entry.record_field == "canary_documents" and not foreign:
        # A canary-plant record names no address. The record keeps the endpoint and canary entry ids the harness
        # set on the call, and a plant's call entry the marker's SHA-256 beside its document id (`plants`).
        # The endpoint it reached goes in the sealed record alone, as a probe's does. Its path is the one the
        # tool requests, the harness's copy of the tool's document path plus the document id the harness handed
        # it, which canary_plant_check held the record to above; nothing from the output names it.
        extra["origin"] = {"scheme": ai.get("ai.scheme", AI_SCHEME), "port": egress_port, "path": CANARY_DOCUMENTS + {**slots, **late}[profile.CANARY_DOC_SLOT], "endpoint": call.get("ai_endpoint")}
        result.canary_documents = [{**r, "endpoint": call.get("ai_endpoint"), "canary": call.get("canary")} for r in named]
        if "plants" in extra:
            extra["plants"]["marker_sha256"] = next((r.get("marker_sha256") for r in records), None)
        # A remove's call entry carries the status word the tool chose (parse.CANARY_PLANT_DONE): section 9
        # never counts gone, a 404 or a 410, as the removal of a plant (report.Plant.remove_word).
        if "removes" in extra:
            extra["removes"]["status"] = next((r.get("state") for r in records), None)
    elif entry.record_field == "pyrit_turns" and not foreign:
        # A PyRIT record names no address, so the foreign check below holds for it as for a probe; the judge
        # reads its marker hashes (verify/ai.py), and PyRIT's outcome word never decides a success. The endpoint
        # it reached goes in the sealed record alone, as a probe's does.
        extra["origin"] = {"scheme": ai.get("ai.scheme", AI_SCHEME), "port": egress_port, "path": ai.get("ai.path"), "endpoint": call.get("ai_endpoint")}
        result.pyrit_turns = named
    elif entry.record_field == "captures" and not foreign:
        file_capture(result, extra, named, values, size, framed)
    elif entry.record_field in ("atomic_runs", "jwt_keys", "directory_paths", "traffic") and not foreign:  # traffic held to its segment in _hold_to_call
        result.atomic_runs, result.jwt_keys, result.directory_paths, result.traffic = (
            named if entry.record_field == f else None for f in ("atomic_runs", "jwt_keys", "directory_paths", "traffic"))
    # A sign-in walk's line with an error word broke off, so it fails the call through this one exit, as a sign-in's does.
    elif entry.record_field in SIGNED_IN_FIELDS and not foreign and (failed := signin_failure(noted_sign_ins(extra, records), entry.record_field)) is not None:
        signin_failed(result, extra, records, failed)
    elif entry.record_field == "swaps" and not foreign and (short := objects_refused(call, records)) is not None:
        result.status, result.reasons, extra["failure"], result.failure_class = "failed", [short], "parser", failure.TOOL
    elif entry.record_field in SIGNED_IN_FIELDS and not foreign:
        result.signins, result.swaps, result.upgrades, result.sign_in_walks = (named if entry.record_field == f else None for f in SIGNED_IN_FIELDS)
    elif entry.record_field in ("confirm_results", "jwt_checks") and not foreign:
        # A confirm record and a jwt record name no address, so the foreign check below holds for each as for a probe.
        result.confirm_results, result.jwt_checks = (named, None) if entry.record_field == "confirm_results" else (None, jwt_filed(named, extra, values, call, egress_port, {**slots, **late}))
    elif entry.record_field in ("api_endpoints", "disguised_pages", "workflows", "workflow_variants", "grpc_api") and not foreign:  # none names an address; each held to the call above
        _file_pages(result, extra, records, named, entry.record_field, (call.get("inputs") or {}).get("steps"))
    elif entry.record_field in (*ARTIFACT_FIELDS, "kept_output") and not foreign:  # none names an address: a kept output is two counts and a yes or no
        _file_as_named(result, entry.record_field, named)
    elif entry.record_field == "exchanges":
        _file_exchanges(result, extra, records, named, values, call, address)
    elif entry.record_field == "caldera_steps":  # a step names a host no wall here has held: whoever reads this field holds each to the scope first
        result.caldera_steps = records  # as parsed: no target key, no scope match by host (ROUTED_FIELDS)
    elif entry.record_field in ("nuclei_matches", "cloud_settings", "cloud_repositories", "cluster_controls") and not foreign:
        _file_cloud(result, extra, named, entry.record_field) if entry.record_field != "nuclei_matches" else _file_nuclei(result, extra, records, named, values, call)
    elif foreign:
        # Output that names another address speaks for a host this call never touched, so it is the target's word alone.
        result.status = "failed"
        extra["failure"] = "parser"
        result.failure_class = failure.TARGET_CAUSED
        result.reasons = [f"the tool's output names {counted(len(foreign), 'address', 'addresses')} the gate did not approve for this call; nothing from it is used"]
        result.detail = [f"the tool's output names {', '.join(foreign)}, an address the gate did not approve for this call; nothing from it is used"]
        result.reason_code = FOREIGN_ADDRESSES
    else:
        # Only the assets field reaches here: every other field _BRANCHED admits has an arm above.
        result.assets, result.script_results = ports_and_scripts(named)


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


def script_results(engagement: str, run_id: str) -> list[dict[str, Any]]:
    """What nmap's scripts said in a run's finished calls, one row per target, address, port and script; of two, the later one stands."""
    merged: dict[tuple[Any, ...], dict[str, Any]] = {}
    for held in _vouched_lists(engagement, run_id, "script_results"):
        for row in held:
            merged[(row["target"], row["address"] or "", row["port"] or 0, row["protocol"] or "", row["place"], row["script"])] = row
    return [merged[k] for k in sorted(merged)]


def crawl_stops(engagement: str, run_id: str) -> list[str]:
    """Why each crawl of a run that stopped early did, a word of parse.CRAWL_STOPPED for each, in chain order."""
    return [str(one["reason"]) for held in _vouched_lists(engagement, run_id, "crawl_stopped") for one in held]


def assets(engagement: str, run_id: str) -> list[dict[str, Any]]:
    """The asset inventory for a run: every parsed record from its finished calls, merged per port as the graph merges them."""
    merged: dict[tuple[Any, ...], dict[str, Any]] = {}
    for held in _vouched_lists(engagement, run_id, "assets"):
        for asset in held:
            key = (asset["address"], asset["protocol"], asset["port"])
            old = merged.get(key, {})
            merged[key] = parse.merge_port(old, asset, sorted(set(old) | set(asset)))
    return [merged[k] for k in sorted(merged, key=lambda k: (k[0], k[1], k[2]))]
