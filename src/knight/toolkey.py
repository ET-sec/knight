"""Token slots: one sealed, single-use token for one tool of the token table and one MCP server or target the signed scope lists.

Architecture decision record (ADR) 0043 item 11 hands a tool its credential as one frame on standard input, and
the rows of PROFILES alone take that frame: `mcp-fuzz` `audience` and `mcp-call` `call_token`, and
`jwt_tool` `live` and `offline`, whose slot is bound to the call's own target (TARGET_BOUND). Each takes a token the
operator supplies for one call, and an MCP tool's slot is bound to the server the token was made for: the mcp_servers entry the profile's one mcp_server_ref input, foreign_server, names. For an `audience`
token that is a server other than the one the call reaches. This module keeps that token on the sealed tool key
store that `knight osint key` uses (records.write_tool_key and the three functions beside it), under a slot name
`<tool>--<server id>` as the store's source name, so the sealed blob's associated data binds it to one engagement, one
slot and one key id, and a blob moved to another slot or engagement does not open.

The audit chain is the record. Adding a token appends one `tool_key` entry `{op: added, source, key_id, replaced}` and
removing or spending one appends `{op: removed, source, key_id}`, the two shapes osint.add_key and osint.remove_key
write, so `knight osint key list`, doctor and this module read one set of entries. A token opens for a call
(open_for_call) only while the chain's last entry for its slot names the key id its file holds, and for
MAX_AGE_SECONDS from the entry that added it, counted through the clock the caller passes in. spend_at_commit checks
the file, the chain and the age again inside the call's commit, under the chain's write lock and before the start
entry, so a second call needs a second token and a token at or past the age cap is refused at its spend with no start
written. The file is removed (unlink_spent) only once the removed entry is written, still under that lock, so a write
that fails leaves the file and the chain's live key as they were; an unlink that fails after the write leaves a file
the chain names removed, which opens for no call and which remove clears. Knight cannot tell a fresh token from one
given again after it was spent, and the age cap then starts again; the issuer's own expiry and single use are the
control there.

A second tier call's first obtained value is kept the same way, in the slot `obtain--<label>` (add_obtained), outside
the token table. It opens for one profile alone, CONFIRM_PROFILE, compared by its exact name, and
only for a label the signed scope's obtain block names in exactly one secrets entry: open_obtained and spend_obtained
are the pair of open_for_call and spend_at_commit for it, with the same chain checks and age cap. spend_obtained takes
no token slot and the token spends take no obtain slot, and PROFILES and is_slot do not change for them. A planned
call's seal adds one field to its added entry, `plan`, the plan reference its start entry carries, and its confirm's
spend adds the same field to the removed entry the run loop writes (run.key_spend), so decision.moved counts each as
that plan record's own work; the operator's add and remove, a token spend and an unplanned call's
entries write the two shapes above.

This module imports records, audit, keystore, broker, scope and the standard library alone. osint imports run, and run imports
this module, so the two chain readers osint has (live_keys and key_added_at) are written again here, and
tests/test_toolkey.py feeds one chain to both and requires the same answers.

Every refusal is one ToolKeyError, except a chain lock held past its wait, which passes through as audit.LockTimeout
for the caller to class infra_transient. A ToolKeyError's fixed words name the engagement and, once a valid slot is
known, the slot; a refusal from keystore.scope_refusal keeps keystore's words. No byte of a token, of a sealed blob or
of text a server wrote is quoted, and a tool or a server id that is refused is not repeated. Every bytearray this
module holds a token in is zeroed in a `finally` unless it is handed on in a broker.Credential, which the caller
zeroes. Of the copies a call makes, the harness zeroes the three buffers it can; the row "An MCP token slot's token is
the operator's word" in docs/engineering/known-gaps.md names them and the three plaintext copies that are never zeroed, among them the
immutable bytes `AESGCM.decrypt` returns inside records.open_tool_key.
"""

from __future__ import annotations

import contextlib
import hmac
import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from knight import audit, broker, keystore, records, scope

# The chain entry kind osint.TOOL_KEY_ENTRY names; tests/test_toolkey.py holds the two equal.
TOOL_KEY_ENTRY = "tool_key"
# How long a token opens for a call, in seconds from the chain entry that added it.
MAX_AGE_SECONDS = 900
# A slot name is a source name of the sealed store (records.SOURCE), so it is at most 64 characters.
SLOT_MAX = 64
SEPARATOR = "--"
# A server id that can name a slot: runs of lower-case letters and digits joined by single hyphens, so the slot name
# splits back into its tool and its server at the one doubled hyphen.
SERVER = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
# A target that can name a target-bound tool's slot (TARGET_BOUND): a hostname in lower case with no trailing dot, its
# labels runs of lower-case letters and digits joined by single hyphens; _is_host also wants a letter in its last label,
# so no IP address is one, and a range or an IPv6 address never matches. An IPv4 address in its one spelling can name a
# slot too (_is_address), and no hostname's slot has an address's name.
HOST = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*(?:\.[a-z0-9]+(?:-[a-z0-9]+)*)*")
ADD = "knight mcp key add"
REMOVE = "knight mcp key remove"
# A target-bound tool's slot is filled and cleared by the identity lane's own command.
TARGET_ADD = "knight identity key add"
TARGET_REMOVE = "knight identity key remove"
# The tool part of the slot a second tier call seals the first value it obtained into, `obtain--<label>`:
# no row of PROFILES, so no profile of the token table takes it on standard input, `knight mcp key add` cannot
# fill it, and slot, ready, open_for_call and spend never name it. CONFIRM's profile alone takes it, through
# open_obtained and spend_obtained. The label's pattern is scope.OBTAIN_LABEL itself, read from the
# scope module this one imports. Its bound is the room a slot name leaves after OBTAIN and
# SEPARATOR, which tests/test_scope.py holds equal to scope.OBTAIN_LABEL_MAX.
OBTAIN = "obtain"
OBTAIN_LABEL = scope.OBTAIN_LABEL
OBTAIN_LABEL_MAX = SLOT_MAX - len(OBTAIN + SEPARATOR)
# What an obtain slot's refusals tell the operator to do, in place of the token table's ADD.
OBTAIN_AGAIN = "a second tier call must obtain a value again"


@dataclass(frozen=True)
class Row:
    """One profile that takes a token frame on standard input: its lane, its tool and its profile name."""

    lane: str
    tool: str
    profile: str


# The token table: the four profiles that may open a token. jwt_tool's offline one takes its token from
# the live one's slot, so each token is spent by one call of either. An empty table refuses every add and every open.
PROFILES: tuple[Row, ...] = (
    Row("mcp", "mcp-fuzz", "audience"),
    Row("mcp", "mcp-call", "call_token"),
    Row("identity", "jwt_tool", "live"),
    Row("identity", "jwt_tool", "offline"),
)
# The tools of the table whose slot is bound to the call's target, a hostname or an IPv4 address the signed scope lists
# once, where an MCP tool's is bound to one mcp_servers entry. The slot is `<tool>--<host>` with the host's dots
# written as underscores: a slot name is a source name of the sealed store (records.SOURCE), which holds no dot, and
# no hostname or address holds an underscore, so the name still gives the target back. An IPv6 address or a range
# target holds no slot in this version (docs/engineering/known-gaps.md).
TARGET_BOUND = ("jwt_tool",)

# The one profile an obtained value opens for, outside PROFILES as OBTAIN is, so the token table,
# is_slot and scripts/check_repo.py STDIN_KEY_PROFILES do not change for it. open_obtained and spend_obtained
# take its profile name alone, compared exactly; check_repo OBTAIN_KEY_PROFILES pins its file, and
# tests/test_toolkey.py holds that file's id equal to CONFIRM_PROFILE.
CONFIRM = Row("web", "confirm", "bearer")
CONFIRM_PROFILE = f"{CONFIRM.tool}.{CONFIRM.profile}"

# The steps a token takes, in order, each named by module and symbol first.
PATH: tuple[str, ...] = (
    "cli._mcp_key_add takes the tool, the server and the signed scope of one slot",
    "cli._tool_key_input reads the token from a terminal with echo off or from --key-fd",
    "toolkey.add checks the slot, the scope and the token",
    "records.write_tool_key seals the token under the slot name",
    "audit.append the tool_key added entry",
    "run.token_route finds the call's table row and the server its mcp_server_ref input names, or for a target-bound "
    "tool the call's own target, as the gate judged it",
    "toolkey.open_for_call checks the table row, the chain's key id and the age cap",
    "records.open_tool_key opens the token into a broker.Credential",
    "run.token_watch keeps the harness's one copy of the token, which the output is searched for",
    "run._execute holds the credential for box.run",
    "audit.append the call's start entry, whose check holds the chain's write lock, with the tool_key removed entry "
    "just ahead of it in the same write",
    "toolkey.spend_at_commit inside that check, before the start entry, checks the file, the chain and the age cap by "
    "the run's clock",
    "records.remove_tool_key removes the sealed file once that write is on disk, still under the lock (audit.append "
    "`after`, toolkey.unlink_spent)",
    "container.key_feed writes the one frame",
    "broker.Credential.zero zeroes the token once its frame is written, and again as box.run and the call end",
    "run.token_in_output searches both streams for the token before any evidence is stored",
    "run.zero_token zeroes the harness's copy once searched, and on every other path the call ends by",
)


class ToolKeyError(Exception):
    """A token slot refused, in fixed words that name the engagement and, once a valid slot is known, the slot; a refusal
    from keystore.scope_refusal keeps keystore's words. No byte of a token, of a sealed blob or of text a server wrote is
    quoted, and a refused tool or server id is not repeated. A chain lock held past its wait is never one: it passes
    through as audit.LockTimeout for the caller to class infra_transient."""


def row(lane: object, tool: object, profile: object) -> Row | None:
    """The token table's row for the lane, tool and profile, or None when the table has none."""
    for each in PROFILES:
        if (each.lane, each.tool, each.profile) == (lane, tool, profile):
            return each
    return None


def _engagement(verified_scope: dict[str, Any]) -> str:
    return str(verified_scope.get("engagement"))


def _name(engagement: str, tool: object, server: object) -> str:
    """The slot name of `tool` and `server`, refused for a tool outside the table, a server id the slug cannot hold and,
    for a target-bound tool, a `server` that is no hostname _is_host takes and no address _is_address takes."""
    tools = list(dict.fromkeys(each.tool for each in PROFILES))
    if not isinstance(tool, str) or tool not in tools:
        named = ", ".join(tools) or "none, as the table is empty"
        raise ToolKeyError(f"engagement {engagement} keeps no token slot for the tool given: a slot is for a tool of the "
                           f"token table ({named})")
    if tool in TARGET_BOUND:
        if not (_is_host(server) or _is_address(server)):
            raise ToolKeyError(f"engagement {engagement} tool {tool}: the target given is no hostname in lower case with "
                               "no trailing dot, its labels runs of letters and digits joined by single hyphens and its "
                               "last label holding a letter, and no IPv4 address in its plain form, so it can name no "
                               "token slot; an IPv6 address or a range target takes no slot in this version")
        name, what = target_slot(tool, str(server)), "target"
    else:
        if not isinstance(server, str) or not SERVER.fullmatch(server):
            raise ToolKeyError(f"engagement {engagement} tool {tool}: the server id given is not runs of lower-case "
                               "letters and digits joined by single hyphens, so it can name no token slot")
        name, what = f"{tool}{SEPARATOR}{server}", "server id"
    if len(name) > SLOT_MAX:
        raise ToolKeyError(f"engagement {engagement} tool {tool}: a slot name is at most {SLOT_MAX} characters, and the "
                           f"{what} given makes it longer, so it can name no token slot")
    return name


def _is_host(value: object) -> bool:
    """Whether `value` is a hostname a target-bound tool's slot can name: HOST, with a letter in its last label."""
    return isinstance(value, str) and HOST.fullmatch(value) is not None and re.search("[a-z]", value.rsplit(".", 1)[-1]) is not None


def _is_address(value: object) -> bool:
    """Whether `value` is one IPv4 address in its one spelling, four numbers with no leading zero."""
    try:
        return isinstance(value, str) and str(ipaddress.IPv4Address(value)) == value
    except ValueError:
        return False


def _target_host(entry: object) -> str | None:
    """A scope target as gate.rego's matches and canonical read it: in lower case, with one trailing dot taken off;
    None for an entry that is no text or not ASCII, which matches no target there (a letter such as the Kelvin sign
    would lower to an ASCII one here)."""
    if not isinstance(entry, str) or not entry.isascii():
        return None
    lowered = entry.lower()
    lowered = lowered[:-1] if lowered.endswith(".") else lowered
    if "%" in lowered:
        # An address with a zone, which the gate folds no further; ipaddress would read it as the address without one.
        return lowered
    try:
        network = ipaddress.ip_network(lowered, strict=False)
    except ValueError:
        return lowered
    if network.num_addresses != 1:
        return lowered
    # The gate reads an address in its canonical form, and an IPv4-mapped IPv6 one as its IPv4 address; a range of one
    # address is that address.
    address = network.network_address
    return (getattr(address, "ipv4_mapped", None) or address).compressed


def target_slot(tool: str, host: str) -> str:
    """The slot name of a target-bound `tool` and `host`, unchecked: `<tool>--<host>` with the host's dots written as
    underscores. _name writes every such slot with it after its checks; knight identity key remove prints it."""
    return f"{tool}{SEPARATOR}{host.replace('.', '_')}"


def _adder(name: str) -> str:
    """The command that fills slot `name`: the identity lane's for a target-bound tool's slot, ADD for any other."""
    return TARGET_ADD if name.partition(SEPARATOR)[0] in TARGET_BOUND else ADD


def _remover(name: str) -> str:
    """The command that clears slot `name`: the identity lane's for a target-bound tool's slot, REMOVE for any other."""
    return TARGET_REMOVE if name.partition(SEPARATOR)[0] in TARGET_BOUND else REMOVE


def slot(tool: object, server: object, verified_scope: dict[str, Any]) -> str:
    """The slot name `<tool>--<server>` for a tool of the token table and a server the verified scope lists once.

    Refused for a tool outside the table, a server id that is not lower-case letters and digits in runs joined by
    single hyphens, a slot name longer than SLOT_MAX, and a server id the scope's mcp_servers lists no time or more than
    once, since a slot is bound to one server. For a target-bound tool (TARGET_BOUND) `server` is a hostname or an IPv4
    address the scope's targets list once, as the gate reads a target (_target_host), and the slot name writes its dots
    as underscores; an IPv6 address or a range target takes no slot.
    """
    engagement = _engagement(verified_scope)
    name = _name(engagement, tool, server)
    if tool in TARGET_BOUND:
        targets = verified_scope.get("targets")
        hosts = [e for e in targets if _target_host(e) == server] if isinstance(targets, list) else []
        if not hosts:
            raise ToolKeyError(f"engagement {engagement} slot {name}: the signed scope does not list this target itself "
                               "under targets, so it takes no token")
        if len(hosts) > 1:
            raise ToolKeyError(f"engagement {engagement} slot {name}: the signed scope lists this target more than one "
                               "time under targets, so it names no one target and takes no token")
        return name
    entries = verified_scope.get("mcp_servers")
    listed = [e for e in entries if isinstance(e, dict) and e.get("id") == server] if isinstance(entries, list) else []
    if not listed:
        raise ToolKeyError(f"engagement {engagement} slot {name}: the signed scope does not list this server under "
                           "mcp_servers, so it takes no token")
    if len(listed) > 1:
        raise ToolKeyError(f"engagement {engagement} slot {name}: the signed scope lists this server id more than one "
                           "time under mcp_servers, so it names no one server and takes no token")
    return name


def is_slot(name: object) -> bool:
    """Whether `name` is a slot name of a tool of the token table: the tool, the separator and a server id, or for a
    target-bound tool a hostname or an IPv4 address with its dots written as underscores."""
    if not isinstance(name, str) or len(name) > SLOT_MAX:
        return False
    tool, sep, server = name.partition(SEPARATOR)
    if not sep or tool not in [each.tool for each in PROFILES]:
        return False
    if tool in TARGET_BOUND:
        target = server.replace("_", ".")
        return "." not in server and (_is_host(target) or _is_address(target))
    return SERVER.fullmatch(server) is not None


def slot_name(label: str) -> str:
    """The slot name `obtain--<label>` of `label`, unchecked: obtain_slot checks the label first, and report._spent_ask
    names the slot of a label a vouched record gives by this one rule."""
    return f"{OBTAIN}{SEPARATOR}{label}"


def seal_within(start_entry: object, seal_seq: object, end_seq: object) -> bool:
    """Whether a seal written at chain entry `seal_seq` lies inside the span of a call whose start entry is
    `start_entry` and whose call entry is at `end_seq`: each an int (a bool is none) and the start before the seal before
    the end. The run loop writes a call's seal after its start entry and before its call entry, so run.sealed_by_done,
    which a confirm's spend asks, and report._spent_ask, which section 9 reads the spent seal's call by, hold a seal to
    its call by this one rule."""
    return (type(start_entry) is int and type(seal_seq) is int and type(end_seq) is int
            and start_entry < seal_seq < end_seq)


def obtain_slot(engagement: str, label: object) -> str:
    """The slot name `obtain--<label>` (slot_name) for a label of the signed scope's label pattern, refused in fixed
    words that do not repeat the label for any other."""
    if not isinstance(label, str) or len(label) > OBTAIN_LABEL_MAX or not OBTAIN_LABEL.fullmatch(label):
        raise ToolKeyError(f"engagement {engagement}: the obtain label given is not one the signed scope's label pattern "
                           "takes, so it can name no key slot")
    return slot_name(label)


def is_obtain_slot(name: object) -> bool:
    """Whether `name` is an obtain slot name: OBTAIN, the separator and a label of the signed scope's label pattern.
    is_slot stays the token table's alone, so no token spend takes an obtain slot (spend_obtained takes one)."""
    if not isinstance(name, str):
        return False
    tool, sep, label = name.partition(SEPARATOR)
    return tool == OBTAIN and bool(sep) and len(label) <= OBTAIN_LABEL_MAX and OBTAIN_LABEL.fullmatch(label) is not None


def live_entries(entries: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The live added tool_key entry of each source in the chain `entries`, by its source: the source's last added
    entry with a key id that is a str and no removed entry after it, read as osint.live_keys reads the chain. An entry
    whose source is no str names no source. live_keys and run.sealed_by_plan read the chain by this one walk."""
    live: dict[str, dict[str, Any]] = {}
    for e in entries:
        d = e.get("data") or {}
        if e.get("kind") != TOOL_KEY_ENTRY or not isinstance(d.get("source"), str):
            continue
        if d.get("op") == "added" and isinstance(d.get("key_id"), str):
            live[d["source"]] = e
        elif d.get("op") == "removed":
            live.pop(d["source"], None)
    return live


def live_keys(entries: list[dict[str, Any]]) -> dict[str, str]:
    """The key id of each source's stored key in the chain `entries`, as osint.live_keys reads them: the key id of each
    source's live added entry (live_entries)."""
    return {source: e["data"]["key_id"] for source, e in live_entries(entries).items()}


def key_added_at(entries: list[dict[str, Any]], tool: object, key_id: object) -> datetime | None:
    """When the chain's first tool_key entry that added `key_id` for `tool` was written, or None when no entry adds it
    or its time cannot be read, as osint.key_added_at reads them."""
    for e in entries:
        d = e.get("data")
        if e.get("kind") != TOOL_KEY_ENTRY or not isinstance(d, dict):
            continue
        if d.get("op") == "added" and d.get("source") == tool and d.get("key_id") == key_id:
            try:
                return datetime.strptime(e.get("time") or "", "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
            except (TypeError, ValueError):
                return None
    return None


def _chain(engagement: str) -> list[dict[str, Any]]:
    """The engagement's verified chain entries. A lock that runs out passes as audit.LockTimeout."""
    try:
        return audit.entries(engagement)
    except audit.LockTimeout:
        raise
    except audit.AuditError as exc:
        raise ToolKeyError(f"the audit chain of engagement {engagement} does not verify, so no token slot is read: {exc}") from exc


def _file_id(engagement: str, name: str) -> str | None:
    try:
        return records.tool_key_id(engagement, name)
    except records.RecordError as exc:
        raise ToolKeyError(f"engagement {engagement} slot {name}: its key file cannot be read: {exc}") from exc


def _check_scope(engagement: str, verified_scope: dict[str, Any]) -> None:
    why = keystore.scope_refusal(engagement, verified_scope)
    if why:
        raise ToolKeyError(why)


def _append(engagement: str, name: str, data: dict[str, Any],
            then: Callable[[list[dict[str, Any]]], str | None] | None = None,
            after: Callable[[], None] | None = None) -> None:
    """Append one tool_key entry, refused once the engagement is closed. `then`, when given, runs under the chain's
    write lock with its verified entries before the entry is written, and a ToolKeyError it raises passes through.
    `after`, when given, runs under the same lock once the entry is written (audit.append). A lock that runs out passes
    as LockTimeout."""
    try:
        audit.append(engagement, TOOL_KEY_ENTRY, data, check=audit.not_closed(engagement, then), after=after)
    except audit.LockTimeout:
        raise
    except audit.AuditError as exc:
        raise ToolKeyError(f"engagement {engagement} slot {name}: the audit chain refused the {data['op']} entry: {exc}") from exc


def _live_key_again(engagement: str, name: str, key: bytes | bytearray) -> str | None:
    """The key id of the slot's stored token when `key` is that token, else None; compared in constant time, and the
    stored token zeroed on every path. A stored token that does not open is None here, so add replaces it."""
    try:
        key_id, current = records.open_tool_key(engagement, name)
    except records.RecordError:
        return None
    try:
        return key_id if hmac.compare_digest(current, key) else None
    finally:
        current[:] = bytes(len(current))


def add(engagement: str, tool: object, server: object, key: bytes | bytearray, verified_scope: dict[str, Any]) -> str:
    """Keep `key` sealed in the slot of `tool` and `server`, replacing an earlier token of the slot; returns its key id.

    Refused, with nothing written: an engagement the verified scope does not name; a slot `slot` refuses; a token
    records.check_key refuses; an engagement that cannot have a writer card (keystore.ensure); and the slot's live
    token given again, since a second added entry would restart its age. records.write_tool_key writes the file, then
    the chain gains one added entry naming the slot, the new key id and the id it replaced. A chain that refuses the
    entry leaves no key file behind. The entry is written only while the slot's file still holds the new key id, read
    under the chain's write lock: a spend's unlink or another add that took the file between the write and the entry
    refuses this add, and the file, which is no longer this add's, is left as it is. The caller zeroes `key`.
    """
    _check_scope(engagement, verified_scope)
    return _keep(engagement, slot(tool, server, verified_scope), key, verified_scope, once=True)


def add_obtained(engagement: str, label: object, value: bytes | bytearray, verified_scope: dict[str, Any], *,
                 call_id: str, plan: dict[str, Any] | None = None) -> str:
    """Keep `value`, the first value a second tier call obtained, sealed in the slot `obtain--<label>`, replacing an
    earlier value of the slot; returns its key id.

    Refused, with nothing written: an engagement the verified scope does not name; a label obtain_slot refuses or the
    signed scope's obtain block does not name in exactly one secrets entry; a value records.check_key refuses; and an
    engagement that cannot have a writer card. The file and the one added entry are written as add writes them, and a
    chain that refuses the entry leaves no file behind. A value equal to the slot's live one is kept again under a new
    key id, and its age starts again: a second tier call that obtains it again is the operator's own new evidence that
    it is current, and the run loop's CONFIRM_ONCE, read from the chain's start entries, still confirms a label once
    whatever its slot holds. The caller zeroes `value`.

    `plan` is the plan reference of the planned call that obtained the value (its sha256, rank and the plan record's
    entry, as its start entry carries it), written into the added entry as `plan`, so decision.moved counts the entry
    as that plan record's own work and never as another's; an unplanned call gives None, and its
    entry has the shape add writes.

    `call_id` is the id of the call that obtained the value, as its call entry names it, written into the added entry
    as `call_id`, so section 9 can name the call whose value a confirm spent and run.sealed_by_done
    can hold the confirm to that call's end. It is required: an id that is no str is refused with nothing written, since
    a seal that names no call is never spent."""
    _check_scope(engagement, verified_scope)
    name = _obtain_name(engagement, label, verified_scope, "nothing was stored")
    if not isinstance(call_id, str):
        raise ToolKeyError(f"engagement {engagement} slot {name}: a value is sealed only under the id of the call that "
                           "obtained it, and none was given, so nothing was stored")
    return _keep(engagement, name, value, verified_scope, once=False, plan=plan, call_id=call_id)


def _obtain_name(engagement: str, label: object, verified_scope: dict[str, Any], what: str) -> str:
    """The slot name of `label`, refused when obtain_slot refuses it or the signed scope's obtain block does not name it in
    exactly one secrets entry, read by scope.obtain_entry; `what` ends the second refusal's words."""
    name = obtain_slot(engagement, label)
    secret, _system = scope.obtain_entry(verified_scope.get("obtain"), label)
    if secret is None:
        raise ToolKeyError(f"engagement {engagement} slot {name}: the signed scope's obtain block names this label in no "
                           f"one secrets entry, so {what}")
    return name


def _keep(engagement: str, name: str, key: bytes | bytearray, verified_scope: dict[str, Any], *, once: bool,
          plan: dict[str, Any] | None = None, call_id: str | None = None) -> str:
    """Seal `key` in the slot `name` and write the one added entry naming it (add, add_obtained). `once` refuses the
    slot's live token given again, which would restart its age. A `plan` reference and a `call_id`, which add_obtained
    alone passes, are written into the entry; the operator's add never writes either."""
    try:
        records.check_key(key)
    except records.RecordError as exc:
        raise ToolKeyError(f"engagement {engagement} slot {name}: the token is refused and nothing was stored: {exc}") from None
    try:
        keystore.ensure(engagement, scope=verified_scope)
        replaced = live_keys(_chain(engagement)).get(name)
        if once and replaced is not None:
            again = _live_key_again(engagement, name, key)
            if again is not None:
                raise ToolKeyError(f"engagement {engagement} slot {name} already keeps this token, as key {again}: adding "
                                   "it again would restart its age, so nothing is written; add a new token instead")
        key_id = records.write_tool_key(engagement, name, key)
    except (keystore.KeystoreError, records.RecordError) as exc:
        raise ToolKeyError(f"engagement {engagement} slot {name}: nothing was stored: {exc}") from exc
    moved: list[str] = []

    def still_ours(entries: list[dict[str, Any]]) -> str | None:
        if _file_id(engagement, name) != key_id:
            moved.append(key_id)
            raise ToolKeyError(f"engagement {engagement} slot {name}: its key file changed while key {key_id} was added, "
                               "so no entry names it; add the token again")
        return None

    data: dict[str, Any] = {"op": "added", "source": name, "key_id": key_id, "replaced": replaced}
    if plan is not None:
        data["plan"] = dict(plan)
    if call_id is not None:
        data["call_id"] = call_id
    try:
        _append(engagement, name, data, then=still_ours)
    except BaseException:
        # A token the chain does not name is never used, so it is not left in the store; a file that is no longer this
        # add's is someone else's to keep or remove.
        if not moved:
            with contextlib.suppress(records.RecordError):
                records.remove_tool_key(engagement, name)
        raise
    return key_id


def remove(engagement: str, tool: object, server: object, verified_scope: dict[str, Any]) -> str:
    """Remove the slot's token and record its id in one removed entry; returns that id.

    The slot need not be listed by the scope any more, so a server taken out of a signed scope can still have its
    token removed. Refused for an engagement the verified scope does not name, a closed one, a tool outside the table
    or a server id the slug rule cannot hold (_name), and a slot that keeps no token.

    The entry and the file's removal are one step under the chain's write lock, as spend's are: under the lock, once
    the closed check passes, the slot's file must still hold the key id read before the lock, and only then is the entry
    written and, once it is on disk, the file removed (unlink_spent). A spend, a remove or an add that took or replaced
    the file before the entry refuses this remove with nothing removed or written, and a write that fails removes
    nothing. A file the chain names no live key for is still removed, so a stray file can be cleared. An unlink that
    fails after the entry is refused in words that say the chain names the key removed and its file opens for no call,
    and a second remove clears that file. A chain lock that stays held past its wait removes nothing and passes as
    audit.LockTimeout.
    """
    _check_scope(engagement, verified_scope)
    name = _name(engagement, tool, server)
    if audit.marker_there(engagement):
        raise ToolKeyError(f"engagement {engagement} is closed, and close removed its tokens with the rest of its store")
    key_id = _file_id(engagement, name)
    if key_id is None:
        raise ToolKeyError(f"engagement {engagement} keeps no token in slot {name}")

    def still_there(entries: list[dict[str, Any]]) -> str | None:
        filed = _file_id(engagement, name)
        if filed is None:
            raise ToolKeyError(f"engagement {engagement} slot {name} keeps no token: it was spent or removed while key "
                               f"{key_id} was being removed, so nothing is removed")
        if filed != key_id:
            raise ToolKeyError(f"engagement {engagement} slot {name}: its key file changed to key {filed} while key "
                               f"{key_id} was being removed, so nothing is removed; remove it again")
        return None

    _append_then_unlink(engagement, name, key_id, still_there)
    return key_id


def listing(engagement: str, now: datetime) -> list[tuple[str, str, int | None, str | None]]:
    """Each live slot of the engagement, as the chain names it: its name, its key id, its age in whole seconds at `now`
    (None when the chain gives no time it was added) and the key id its file holds, read from the file's clear head
    (None when no file is there or it cannot be read). A file key id other than the chain's is a slot `ready` refuses,
    so the caller names it as opening for no call. Nothing is opened."""
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ToolKeyError(f"engagement {engagement}: the clock given has no time zone, so no age can be told")
    entries = _chain(engagement)
    out: list[tuple[str, str, int | None, str | None]] = []
    for name, key_id in sorted(live_keys(entries).items()):
        if not is_slot(name):
            continue
        added = key_added_at(entries, name, key_id)
        try:
            filed = _file_id(engagement, name)
        except ToolKeyError:
            # A file that cannot be read holds no key id a call could open, and one such file does not hide the rest.
            filed = None
        out.append((name, key_id, None if added is None else int((now - added).total_seconds()), filed))
    return out


def ready(engagement: str, verified_scope: dict[str, Any], table_row: object, server: object,
          now: datetime) -> tuple[str, str]:
    """The slot name and the live key id of the slot of `table_row`'s tool and `server`, when its token would open for
    one call at the time `now`. Nothing is opened and nothing is written.

    Refused: a row that is not one of PROFILES; an engagement the verified scope does not name; a slot `slot` refuses;
    a slot the chain names no live key for, or whose file holds another key id or none; a key the chain gives no added
    time for; a clock with no time zone; a time before the added entry; and an age of MAX_AGE_SECONDS or more. A chain
    whose lock stays held past the wait raises audit.LockTimeout. run.execute asks this before the gate and any name
    lookup, open_for_call asks it again at the open, and spend_at_commit checks the file, the chain and the age once
    more inside the call's commit.
    """
    if table_row not in PROFILES or not isinstance(table_row, Row):
        raise ToolKeyError(f"engagement {engagement}: the call's profile is not a row of the token table, so no token opens for it")
    _check_scope(engagement, verified_scope)
    name = slot(table_row.tool, server, verified_scope)
    entries = _chain(engagement)
    live = live_keys(entries).get(name)
    filed = _file_id(engagement, name)
    if live is None and filed is None:
        raise ToolKeyError(f"engagement {engagement} keeps no token in slot {name}; add one with {_adder(name)}")
    if live is None:
        raise ToolKeyError(f"engagement {engagement} slot {name} holds key file {filed}, and no tool_key entry in the "
                           "audit chain names it, so it is never used")
    if filed is None:
        raise ToolKeyError(f"the audit chain names key {live} for slot {name} of engagement {engagement}, and no key file "
                           f"holds it; add a new token with {_adder(name)}")
    if filed != live:
        raise ToolKeyError(f"the audit chain names key {live} for slot {name} of engagement {engagement}, and its key file "
                           f"holds key {filed}, so it is not used")
    _check_age(engagement, name, live, entries, now)
    return name, live


def _check_age(engagement: str, name: str, live: str, entries: list[dict[str, Any]], now: datetime,
               again: str | None = None) -> None:
    """Refuse key `live` of slot `name` when `entries` give no time it was added, `now` has no time zone or is before
    that time, or its age at `now` is MAX_AGE_SECONDS or more. ready and obtained_ready ask this at the open and _take
    at the spend; `again` ends the age's refusal: an obtain slot's OBTAIN_AGAIN, or by default the slot's add
    command (_adder)."""
    added = key_added_at(entries, name, live)
    if added is None:
        raise ToolKeyError(f"the audit chain gives no time key {live} of slot {name} in engagement {engagement} was added, "
                           "so its age cannot be told and it is not used")
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ToolKeyError(f"engagement {engagement} slot {name}: the clock given has no time zone, so the age of key "
                           f"{live} cannot be told and it is not used")
    age = now - added
    if age < timedelta(0):
        raise ToolKeyError(f"engagement {engagement} slot {name}: the time given is before the audit chain's entry that "
                           f"added key {live}, so its age cannot be told and it is not used")
    if age >= timedelta(seconds=MAX_AGE_SECONDS):
        raise ToolKeyError(f"key {live} of slot {name} in engagement {engagement} was added {int(age.total_seconds())} "
                           f"seconds ago, and a token is used for at most {MAX_AGE_SECONDS} seconds, so it is not used; "
                           f"{again if again is not None else f'add a new one with {_adder(name)}'}")


def open_for_call(engagement: str, verified_scope: dict[str, Any], table_row: object, server: object,
                  now: datetime) -> broker.Credential:
    """The token of the slot of `table_row`'s tool and `server`, opened for one call at the time `now`.

    Refused before the token is opened for what `ready` refuses, in its words. The opened token's key id must be the
    chain's too. The token is returned in a broker.Credential the caller zeroes, and zeroed here on every other path. A
    chain whose lock stays held past the wait, at its read in `ready` or at the writer card's read in
    records.open_tool_key, raises audit.LockTimeout.
    """
    name, live = ready(engagement, verified_scope, table_row, server, now)
    return _open(engagement, name, live)


def _confirm_profile(engagement: str, profile_name: object, what: str) -> None:
    """Refuse every profile name but CONFIRM_PROFILE, compared as an exact str and never repeated; `what` ends the words."""
    if type(profile_name) is not str or profile_name != CONFIRM_PROFILE:
        raise ToolKeyError(f"engagement {engagement}: the call's profile is not {CONFIRM_PROFILE}, the one profile an "
                           f"obtained value opens for, so {what}")


def obtained_ready(engagement: str, verified_scope: dict[str, Any], profile_name: object, label: object,
                   now: datetime) -> tuple[str, str]:
    """The slot name and the live key id of the obtain slot of `label`, when its value would open for one call of the
    confirm profile at the time `now`. Nothing is opened and nothing is written.

    Refused: a profile name that is not exactly CONFIRM_PROFILE; an engagement the verified scope does not name; a label
    obtain_slot refuses or the signed scope's obtain block names in no one secrets entry; a slot the chain names no live
    key for, or whose file holds another key id or none; and what _check_age refuses. A chain whose lock stays held past
    the wait raises audit.LockTimeout. The run loop asks this before the gate, open_obtained asks it again at the open,
    and spend_obtained checks the file, the chain and the age once more inside the call's commit.
    """
    what = "no value opens for it"
    _confirm_profile(engagement, profile_name, what)
    _check_scope(engagement, verified_scope)
    name = _obtain_name(engagement, label, verified_scope, what)
    entries = _chain(engagement)
    live = live_keys(entries).get(name)
    filed = _file_id(engagement, name)
    if live is None and filed is None:
        raise ToolKeyError(f"engagement {engagement} keeps no value in slot {name}: no second tier call sealed one for "
                           "this label, or it was spent")
    if live is None:
        raise ToolKeyError(f"engagement {engagement} slot {name} holds key file {filed}, and no tool_key entry in the "
                           "audit chain names it, so it is never used")
    if filed is None:
        raise ToolKeyError(f"the audit chain names key {live} for slot {name} of engagement {engagement}, and no key file "
                           f"holds it; {OBTAIN_AGAIN}")
    if filed != live:
        raise ToolKeyError(f"the audit chain names key {live} for slot {name} of engagement {engagement}, and its key file "
                           f"holds key {filed}, so it is not used")
    _check_age(engagement, name, live, entries, now, OBTAIN_AGAIN)
    return name, live


def open_obtained(engagement: str, verified_scope: dict[str, Any], profile_name: object, label: object,
                  now: datetime) -> broker.Credential:
    """The value of the obtain slot of `label`, opened for one call of the confirm profile at the time `now`,
    the pair of open_for_call for the one profile outside the token table.

    Refused before the value is opened for what obtained_ready refuses, in its words. The opened value's key id must be
    the chain's too. It is returned in a broker.Credential the caller zeroes, and zeroed here on every other path. A
    chain whose lock stays held past the wait raises audit.LockTimeout, as open_for_call's does.
    """
    name, live = obtained_ready(engagement, verified_scope, profile_name, label, now)
    return _open(engagement, name, live)


def _open(engagement: str, name: str, live: str) -> broker.Credential:
    """The slot `name`'s key, opened once `ready` or obtained_ready passed it as `live`, in a broker.Credential the
    caller zeroes; zeroed here on every other path (open_for_call, open_obtained)."""
    try:
        key_id, key = records.open_tool_key(engagement, name)
    except records.ChainUnread as exc:
        if exc.transient:
            # The chain's lock stayed held while the writer card was read: Knight's own scheduling, so it passes as
            # audit.LockTimeout, as _chain and _append pass one, and the caller refuses the call infra_transient.
            raise audit.LockTimeout(f"engagement {engagement} slot {name}: key {live} was not opened, as the audit "
                                    f"chain's lock stayed held: {exc.cause}") from exc.cause
        raise ToolKeyError(f"engagement {engagement} slot {name}: key {live} does not open: {exc}") from None
    except records.RecordError as exc:
        raise ToolKeyError(f"engagement {engagement} slot {name}: key {live} does not open: {exc}") from None
    handed = False
    try:
        if key_id != live:
            raise ToolKeyError(f"the audit chain names key {live} for slot {name} of engagement {engagement}, and its key "
                               f"file opened as key {key_id}, so it is not used")
        try:
            credential = broker.Credential(key_id, key)
        except broker.BrokerError as exc:
            raise ToolKeyError(f"engagement {engagement} slot {name}: key {live} cannot be held: {exc}") from None
        handed = True
        return credential
    finally:
        if not handed:
            key[:] = bytes(len(key))


def _spend_name(engagement: str, slot_name: object, key_id: object, obtained: bool = False) -> tuple[str, str]:
    """The slot name and key id a spend was given, refused without being repeated when the slot is no slot of the token
    table (an obtain slot when `obtained`, for spend_obtained) or the key id is not 16 lower-case hexadecimal digits."""
    if obtained and not is_obtain_slot(slot_name):
        raise ToolKeyError(f"engagement {engagement}: the slot given is no obtain slot, so nothing is spent")
    if not obtained and not is_slot(slot_name):
        raise ToolKeyError(f"engagement {engagement}: the slot given is no slot of the token table, so nothing is spent")
    if not isinstance(slot_name, str):
        raise ToolKeyError(f"engagement {engagement}: the slot given is no slot name, so nothing is spent")
    if not isinstance(key_id, str) or not records.KEY_ID.fullmatch(key_id):
        raise ToolKeyError(f"engagement {engagement} slot {slot_name}: the key id given is not 16 lower-case hexadecimal "
                           "digits, so nothing is spent")
    return slot_name, key_id


def _take(engagement: str, name: str, key_id: str, now: datetime, entries: list[dict[str, Any]],
          again: str | None = None) -> None:
    """The checks of the token's single use, run under the chain's write lock with its verified `entries`: the slot's
    file must hold `key_id`, the chain's last entry for the slot must name it live, and its age at `now` must be under
    MAX_AGE_SECONDS (_check_age). Nothing is removed here, and a refusal here removes nothing: the caller writes the
    removed entry, and its file is removed once that write is on disk (unlink_spent). A folder flush that fails after
    the file is unlinked there leaves the file gone, which unlink_spent reads again and counts as removed, so that
    spend completes rather than refusing. An unlink that did not go through refuses for the lockless callers
    spend() and remove(), in words that say the file opens for no call; a call's commit cannot refuse there, since its
    start entry is already written, so it records the reason on the call (run.unlink_spent, token_file_stayed).
    `again` ends the age's refusal (_check_age)."""
    filed = _file_id(engagement, name)
    if filed is None:
        raise ToolKeyError(f"engagement {engagement} slot {name} keeps no token: it was spent or removed, so this call "
                           "has none to spend")
    if filed != key_id:
        raise ToolKeyError(f"engagement {engagement} slot {name} holds key {filed}, and the call opened key {key_id}, "
                           "so nothing is spent")
    if live_keys(entries).get(name) != key_id:
        raise ToolKeyError(f"the audit chain does not name key {key_id} as the live token of slot {name} of "
                           f"engagement {engagement}, so nothing is spent")
    _check_age(engagement, name, key_id, entries, now, again)


def unlink_spent(engagement: str, name: str, key_id: str) -> str | None:
    """Remove the slot's file once a removed entry naming `key_id` is written, under the chain's write lock that wrote
    it (audit.append `after`); returns why the file stays, or None.

    The file's key id is read again first, and a file that holds another key, which an add wrote outside the lock since
    the entry, is left for that add's own entry. A file already gone is None. records.remove_tool_key raises once the
    unlink went through and only the folder's flush failed; the file is read again then, and a file that is gone counts
    as removed, so the chain and the folder agree. A file that stays is one the chain names removed: it opens for no
    call (ready) and remove clears it."""
    try:
        if _file_id(engagement, name) != key_id:
            return None
        records.remove_tool_key(engagement, name)
    except (ToolKeyError, records.RecordError) as exc:
        with contextlib.suppress(ToolKeyError):
            if _file_id(engagement, name) is None:
                return None
        return str(exc)
    return None


def _append_then_unlink(engagement: str, name: str, key_id: str,
                        check: Callable[[list[dict[str, Any]]], str | None]) -> None:
    """Write one removed entry for `key_id` once `check` passes under the chain's write lock, then remove the slot's
    file under that lock (unlink_spent). A file that stays after the entry is refused in words that say so."""
    stayed: list[str] = []

    def unlink() -> None:
        why = unlink_spent(engagement, name, key_id)
        if why is not None:
            stayed.append(why)

    _append(engagement, name, {"op": "removed", "source": name, "key_id": key_id}, then=check, after=unlink)
    if stayed:
        raise ToolKeyError(f"engagement {engagement} slot {name}: key {key_id} is named removed in the audit chain, and its "
                           f"file was not removed: {stayed[0]}; that file opens for no call, and {_remover(name)} clears it")


def spend_at_commit(engagement: str, slot_name: object, key_id: object, now: datetime,
                    entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Spend the slot's token inside the check of a call's commit, under the chain's write lock that check holds, and
    return the data of the removed entry the commit writes in that same append, ahead of its start entry (audit.append
    `lead`).

    `entries` are the verified entries the check was given and `now` is the run's clock. The checks are spend's
    (_take): a slot whose file is gone or holds another key, a chain that does not name the key live, and an age at
    `now` of MAX_AGE_SECONDS or more are refused, and the caller then refuses the commit, so no start entry is written
    and the call's approval and plan rank are not spent. Nothing is removed here: the caller removes the file with
    unlink_spent once the removed entry and its start are written, under the same lock, so a commit that fails after
    this returns leaves the file and the chain's live key as they were, and the call can run again.
    """
    name, key = _spend_name(engagement, slot_name, key_id)
    _take(engagement, name, key, now, entries)
    return {"op": "removed", "source": name, "key_id": key}


def spend_obtained(engagement: str, profile_name: object, slot_name: object, key_id: object, now: datetime,
                   entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Spend an obtain slot's value inside the check of a confirm call's commit, as spend_at_commit spends a token, and
    return the data of the removed entry the commit writes ahead of its start entry.

    The pair of spend_at_commit for the one profile outside the token table: a profile name that is not exactly
    CONFIRM_PROFILE and a slot name that is no obtain slot, a token slot among them, are refused without being
    repeated, and spend_at_commit and spend refuse an obtain slot (is_slot), so neither spend takes the other's slot.
    The checks are then _take's, with the obtain slot's words for the age, and nothing is removed here: the caller
    removes the file with unlink_spent once the removed entry and its start are written.
    """
    _confirm_profile(engagement, profile_name, "nothing is spent")
    name, key = _spend_name(engagement, slot_name, key_id, obtained=True)
    _take(engagement, name, key, now, entries, OBTAIN_AGAIN)
    return {"op": "removed", "source": name, "key_id": key}


def spend(engagement: str, slot_name: object, key_id: object, now: datetime) -> None:
    """Spend the slot's token for a caller that holds no chain lock: append one removed entry and remove its file, as one
    step under the chain's write lock. A call's commit spends its token with spend_at_commit instead, under its own lock.

    The entry and the file's removal are the single use. Under the lock, before the entry is written, the checks of
    spend_at_commit run (_take): the slot's file must hold `key_id`, the chain's last entry for the slot must name it
    live and its age at `now`, the run's clock, must be under MAX_AGE_SECONDS, and only then is the entry written and,
    once it is on disk, the file removed (unlink_spent), so no remove or other spend can come between the check and the
    unlink. A second spend of the slot, a spend of a key id the file does not hold, one the chain already names removed,
    and one at or past the age cap are refused with nothing removed or written, and a write that fails removes nothing.
    An unlink that fails after the entry is refused in words that say the chain names the key removed and its file
    opens for no call. A slot name that is no slot of the token table and a key id that is not 16 lower-case
    hexadecimal digits are refused without being repeated. A chain lock that stays held past its wait removes nothing
    and passes as audit.LockTimeout.
    """
    name, key = _spend_name(engagement, slot_name, key_id)

    def checks(entries: list[dict[str, Any]]) -> str | None:
        _take(engagement, name, key, now, entries)
        return None

    _append_then_unlink(engagement, name, key, checks)
