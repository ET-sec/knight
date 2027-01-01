"""M5 key route K1: src/knight/toolkey.py keeps one sealed single-use token slot for each of the two token profiles'
tools and one Model Context Protocol (MCP) server the signed scope lists, and `knight mcp key add`, `list` and
`remove` add, list and remove one.

A slot is `<tool>--<server id>`, the source name of the sealed tool key store (records.write_tool_key), so the sealed
blob's associated data binds it to one engagement, one slot and one key id. The audit chain's `tool_key` entries name
the slot and the key id, in the two shapes `knight osint key` writes, and never a byte of the token. A token opens for
a call only while the chain names the file's key id and for MAX_AGE_SECONDS from the entry that added it, counted
through a clock the caller passes in, so no test here reads the wall clock for a bound.

Each test here failed before K1 for want of the module: there was no src/knight/toolkey.py, no table of the two token
profiles and no `knight mcp key` command. Every token below is synthetic.
"""

from __future__ import annotations

import argparse
import ast
import dataclasses
import errno
import getpass
import inspect
import os
import re
import sys
import warnings
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import get_type_hints

import pytest
import yaml

from knight import audit, broker, cli, doctor, keystore, osint, records, scope, toolkey
from test_osint_keys import BROKER, UNKNOWN_WORDS, _never_getpass, _Stdin, descriptor
from test_run import audience_profile, home, token_profile, token_world  # noqa: F401 - fixtures

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "scope" / "lab.yaml"
ENGAGEMENT = "lab-001"
SERVERS = (
    {"id": "ledgerline", "target": "ledgerline.lab.test", "scheme": "http", "port": 8000, "path": "/mcp", "transport": "streamable_http"},
    {"id": "reports", "target": "reports.lab.test", "scheme": "http", "port": 8001, "path": "/mcp", "transport": "streamable_http"},
)
FUZZ, CALL = "mcp-fuzz", "mcp-call"
TOKEN = b"knightmcptokenmarker7a3e19c04b"  # gitleaks:allow
OTHER = b"knightmcptokensecond52d8b06f1e"  # gitleaks:allow
OSINT_KEY = b"KNIGHTOSINTKEYCANARY5d1f0b37c2"  # gitleaks:allow
# The words a planner surface would be named by (tests/test_mcp_fuzz_surface.py SURFACES).
SURFACES = re.compile(r"joust|navigator|activity|dry.?run|attack|advisor|planner", re.IGNORECASE)


@pytest.fixture
def signed(tmp_path):
    """The example scope with two mcp_servers entries, signed with a throwaway key: its path, its public key and the
    verified scope."""
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["mcp_servers"] = [dict(s) for s in SERVERS]
    path = tmp_path / "lab.yaml"
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return path, public, scope.verify(path, public)


@pytest.fixture
def no_terminal(monkeypatch):
    """Standard input that is no terminal and fails the test when read, and a getpass that fails the test."""
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    monkeypatch.setattr(getpass, "getpass", _never_getpass)


def add_argv(signed, tool: str = FUZZ, server: str = "reports", *more: str) -> list[str]:
    path, public, _ = signed
    return ["mcp", "key", "add", "--scope", str(path), "--pub", str(public), "--tool", tool, "--server", server, *more]


def remove_argv(signed, tool: str = FUZZ, server: str = "reports") -> list[str]:
    path, public, _ = signed
    return ["mcp", "key", "remove", "--scope", str(path), "--pub", str(public), "--tool", tool, "--server", server]


def add_fd(signed, key: bytes, tool: str = FUZZ, server: str = "reports") -> int:
    return cli.main(add_argv(signed, tool, server, "--key-fd", str(descriptor(key + b"\n"))))


def key_entries(engagement: str = ENGAGEMENT) -> list[dict]:
    if not audit.chain_path(engagement).exists():
        return []
    return [e["data"] for e in audit.read(engagement) if e["kind"] == "tool_key"]


def slot_file(name: str, engagement: str = ENGAGEMENT) -> Path:
    return records.toolkeys_dir(engagement) / f"{name}.key"


def files_under(folder: Path) -> list[Path]:
    return sorted(p for p in folder.rglob("*") if p.is_file()) if folder.exists() else []


def leaked(key: bytes, *texts: str) -> list[str]:
    """Where `key` shows in plaintext: each text given that holds it, and each file under the Knight home that does."""
    found = [f"text {n}" for n, text in enumerate(texts) if key.decode() in text]
    return found + [str(p) for p in files_under(records.home()) if key in p.read_bytes()]


def added_at(name: str, key_id: str, engagement: str = ENGAGEMENT) -> datetime:
    when = toolkey.key_added_at(audit.entries(engagement), name, key_id)
    assert when is not None
    return when


def open_now(verified, tool: str, server: str, now: datetime) -> broker.Credential:
    row = next(r for r in toolkey.PROFILES if r.tool == tool)
    return toolkey.open_for_call(ENGAGEMENT, verified, row, server, now)


def test_the_table_holds_exactly_the_audience_and_call_token_profiles():
    # The standard input frame of architecture decision record (ADR) 0043 item 11 goes to exactly two named
    # profiles; jwt_tool's live one joined them, whose slot is bound to a target, and its offline one,
    # which reads the same slot. The offline row failed before.
    assert toolkey.PROFILES == (toolkey.Row("mcp", FUZZ, "audience"), toolkey.Row("mcp", CALL, "call_token"),
                                toolkey.Row("identity", JWT, "live"), toolkey.Row("identity", JWT, "offline"))
    assert [(r.lane, r.tool, r.profile) for r in toolkey.PROFILES] == [("mcp", FUZZ, "audience"), ("mcp", CALL, "call_token"),
                                                                       ("identity", JWT, "live"), ("identity", JWT, "offline")]
    assert toolkey.TARGET_BOUND == (JWT,)
    with pytest.raises(dataclasses.FrozenInstanceError):
        toolkey.PROFILES[0].profile = "definitions"  # type: ignore[misc]
    assert toolkey.row("mcp", FUZZ, "audience") is toolkey.PROFILES[0]
    assert toolkey.row("mcp", CALL, "call_token") is toolkey.PROFILES[1]
    for other in (("mcp", FUZZ, "definitions"), ("mcp", FUZZ, "authorization"), ("mcp", FUZZ, "protocol"),
                  ("mcp", CALL, "reproduce_passthrough"), ("mcp", "mcp-scan", "inspect"), ("web", FUZZ, "audience"),
                  ("osint", CALL, "call_token"), ("mcp", "MCP-FUZZ", "audience"), ("mcp", FUZZ, "Audience")):
        assert toolkey.row(*other) is None, other
    # The age cap, in seconds.
    assert toolkey.MAX_AGE_SECONDS == 900
    # The steps a token takes, in order, each named by module and symbol, and each one that exists at
    # this commit is a real function (the run.py steps are held to the code by the recorder test).
    assert isinstance(toolkey.PATH, tuple) and toolkey.PATH[0].startswith("cli._mcp_key_add")
    named = [step.split()[0] for step in toolkey.PATH]
    assert named[:8] == ["cli._mcp_key_add", "cli._tool_key_input", "toolkey.add", "records.write_tool_key", "audit.append",
                         "run.token_route", "toolkey.open_for_call", "records.open_tool_key"]
    assert "toolkey.spend_at_commit" in named and named.index("toolkey.spend_at_commit") < named.index("container.key_feed")
    # The read, the hold, the scan and the zeroing each name the symbol that does the work.
    assert {"run.token_watch", "run._execute", "run.token_in_output", "run.zero_token", "broker.Credential.zero"} <= set(named)
    from knight import container, run
    homes = {"cli": cli, "toolkey": toolkey, "records": records, "audit": audit, "container": container, "run": run, "broker": broker}
    for step in named:
        module, _, symbol = step.partition(".")
        found: object = homes[module]
        for part in symbol.split("."):
            found = getattr(found, part)
        assert callable(found), step


def test_a_slot_name_is_the_tool_and_one_server_and_a_tool_outside_the_table_or_a_bad_server_id_is_refused(signed):
    _, _, verified = signed
    assert toolkey.slot(FUZZ, "reports", verified) == "mcp-fuzz--reports"
    assert toolkey.slot(CALL, "ledgerline", verified) == "mcp-call--ledgerline"
    # A tool outside the table, whatever it is, is refused in fixed words that name the engagement and never the word.
    for tool in ("mcp-scan", "nmap", "crtsh", "MCP-FUZZ", "mcp-fuzz ", "", "mcp-fuzz--reports", 7, None):
        with pytest.raises(toolkey.ToolKeyError) as exc:
            toolkey.slot(tool, "reports", verified)
        said = str(exc.value)
        assert f"engagement {ENGAGEMENT}" in said and "keeps no token slot" in said, said
        if isinstance(tool, str) and tool not in (FUZZ, CALL) and tool:
            assert tool not in said, (tool, said)
    # A server id the slug rule cannot hold: refused, naming the tool, and never the id given.
    for server in ("Reports", "re--ports", "-reports", "reports-", "re_ports", "re.ports", "reports\n", " reports",
                   "", "réports", "a" * 65, 8001, None):
        with pytest.raises(toolkey.ToolKeyError) as exc:
            toolkey.slot(FUZZ, server, verified)
        said = str(exc.value)
        assert f"engagement {ENGAGEMENT}" in said and f"tool {FUZZ}" in said and "server id" in said, said
        if isinstance(server, str) and server:
            assert server not in said, (server, said)
    # The whole slot name is a source name of the store: at most 64 characters.
    fits = "a" * (64 - len(FUZZ) - 2)
    listed = dict(verified, mcp_servers=[*verified["mcp_servers"], dict(SERVERS[0], id=fits, port=8002)])
    assert len(toolkey.slot(FUZZ, fits, listed)) == 64
    with pytest.raises(toolkey.ToolKeyError, match="at most 64 characters"):
        toolkey.slot(FUZZ, fits + "a", dict(listed, mcp_servers=[*listed["mcp_servers"], dict(SERVERS[0], id=fits + "a", port=8003)]))
    # A server the scope lists twice is no one server, so it takes no slot.
    twice = dict(verified, mcp_servers=[*verified["mcp_servers"], dict(SERVERS[1], port=8009)])
    with pytest.raises(toolkey.ToolKeyError, match="more than one"):
        toolkey.slot(FUZZ, "reports", twice)
    # A scope whose mcp_servers is missing or not a list lists no server.
    for given in ({k: v for k, v in verified.items() if k != "mcp_servers"}, dict(verified, mcp_servers="reports")):
        with pytest.raises(toolkey.ToolKeyError, match="does not list"):
            toolkey.slot(FUZZ, "reports", given)


JWT = "jwt_tool"
HOST = "juice-shop.lab.test"


def test_a_jwt_tool_slot_is_bound_to_a_hostname_target_the_signed_scope_lists_once(signed):
    # jwt_tool's token slot is bound to a hostname target the signed scope lists once,
    # as an MCP tool's is bound to an mcp_servers entry. A slot name is a source name of the sealed store, which holds
    # no dot, so the host's dots are written as underscores, which no hostname holds; a range or an IPv6 address target
    # holds no slot in this version (docs/engineering/known-gaps.md). Failed before: jwt_tool was no tool of the token table.
    _, _, verified = signed
    assert toolkey.Row("identity", JWT, "live") in toolkey.PROFILES
    assert verified["targets"] == [HOST]
    assert toolkey.slot(JWT, HOST, verified) == "jwt_tool--juice-shop_lab_test"
    assert toolkey.is_slot("jwt_tool--juice-shop_lab_test")
    # The scope's own spelling of the target is read as the gate reads it: case and one trailing dot do not matter.
    assert toolkey.slot(JWT, HOST, dict(verified, targets=["Juice-Shop.Lab.Test."])) == "jwt_tool--juice-shop_lab_test"
    # A host the scope does not list, or lists twice, takes no slot.
    with pytest.raises(toolkey.ToolKeyError, match="does not list"):
        toolkey.slot(JWT, "other.lab.test", verified)
    with pytest.raises(toolkey.ToolKeyError, match="more than one"):
        toolkey.slot(JWT, HOST, dict(verified, targets=[HOST, HOST + "."]))
    # A range, an IPv6 address, an address off its one spelling and a host the form cannot hold take no slot, even when
    # the scope lists it, in words that name the engagement and the tool and never the value given.
    for host in ("10.20.0.05", "10.20.0.5.", "10.20.0.0/24", "10.20.0.5/32", "fe80::1", "fe80::1%eth0", "::ffff:10.20.0.5", "1.2.3", "167772165", "Juice-Shop.lab.test", HOST + ".",
                 "juice_shop.lab.test", "juice--shop.lab.test", "xn--bcher-kva.example", ".lab.test", "lab..test", "", 7, None):
        listed = dict(verified, targets=[*verified["targets"], host]) if isinstance(host, str) else verified
        with pytest.raises(toolkey.ToolKeyError) as exc:
            toolkey.slot(JWT, host, listed)
        said = str(exc.value)
        assert f"engagement {ENGAGEMENT}" in said and f"tool {JWT}" in said and "hostname" in said, said
        if isinstance(host, str) and host:
            assert host not in said, (host, said)
    for name in ("jwt_tool--10_20_0_05", "jwt_tool--10_20_0", "jwt_tool--juice-shop.lab.test", "jwt_tool--", "jwt_tool--juice--shop",
                 "mcp-fuzz--juice-shop_lab_test", "jwt_tool--_lab_test"):
        assert not toolkey.is_slot(name), name
    # The whole slot name is at most 64 characters, so a host is at most 54.
    host = "a" * 50 + ".lab"
    assert len(toolkey.slot(JWT, host, dict(verified, targets=[host]))) == 64
    with pytest.raises(toolkey.ToolKeyError, match="at most 64 characters"):
        toolkey.slot(JWT, "a" + host, dict(verified, targets=["a" + host]))
    # An MCP tool's slot is still bound to an mcp_servers entry alone, never to a target.
    with pytest.raises(toolkey.ToolKeyError, match="does not list"):
        toolkey.slot(FUZZ, "juice-shop", dict(verified, targets=["juice-shop"]))


def test_a_jwt_tool_slot_may_be_bound_to_one_ipv4_address_the_signed_scope_lists_once(signed):
    # An IPv4 address target in its one spelling holds a slot as a hostname does, when the
    # scope lists that address itself, once. A range that holds it lists no address. Failed before: an address was
    # refused as no hostname.
    _, _, verified = signed
    listed = dict(verified, targets=[HOST, "10.20.0.5"])
    assert toolkey.slot(JWT, "10.20.0.5", listed) == "jwt_tool--10_20_0_5" and toolkey.is_slot("jwt_tool--10_20_0_5")
    # The slot is that address's alone: no hostname's slot has its name, since a hostname's last label holds a letter.
    assert toolkey.slot(JWT, HOST, listed) == "jwt_tool--juice-shop_lab_test"
    for targets in ([HOST], [HOST, "10.20.0.0/24"], [HOST, "10.20.0.4/31"], [HOST, "10.20.0.50"], [HOST, "::ffff:10.20.0.5%eth0"]):
        with pytest.raises(toolkey.ToolKeyError, match="does not list"):
            toolkey.slot(JWT, "10.20.0.5", dict(verified, targets=targets))
    # Listed twice in spellings the gate reads as one address, it names no one target.
    for again in ("10.20.0.5", "10.20.0.5.", "::ffff:10.20.0.5", "::FFFF:0a14:0005", "10.20.0.5/32", "::ffff:10.20.0.5/128"):
        with pytest.raises(toolkey.ToolKeyError, match="more than one"):
            toolkey.slot(JWT, "10.20.0.5", dict(verified, targets=["10.20.0.5", again]))
    # A range of one address is that address, in either count.
    assert toolkey.slot(JWT, "10.20.0.5", dict(verified, targets=[HOST, "10.20.0.5/32"])) == "jwt_tool--10_20_0_5"
    # A wider range beside it changes nothing: the address is still listed once.
    assert toolkey.slot(JWT, "10.20.0.5", dict(verified, targets=["10.20.0.0/24", "10.20.0.5"])) == "jwt_tool--10_20_0_5"
    # An MCP tool's slot takes no address.
    with pytest.raises(toolkey.ToolKeyError, match="can name no token slot"):
        toolkey.slot(FUZZ, "10.20.0.5", listed)


def identity_argv(signed, verb: str, host: str = HOST, *more: str) -> list[str]:
    path, public, _ = signed
    return ["identity", "key", verb, "--scope", str(path), "--pub", str(public), "--target", host, *more]


def test_the_identity_key_command_keeps_a_jwt_tool_token_for_a_listed_hostname_alone(signed, no_terminal, capsys):
    # knight identity key add keeps jwt_tool's token sealed in the slot of a hostname
    # target the signed scope lists once, read as knight mcp key add reads one; list names the slot and remove clears it.
    # An address, a range or a host the scope does not list is refused before the token is asked for, and the MCP
    # command takes MCP tools alone. Failed before: there was no identity command.
    assert cli.main(identity_argv(signed, "add", HOST, "--key-fd", str(descriptor(TOKEN + b"\n")))) == 0
    out = capsys.readouterr().out
    assert "slot jwt_tool--juice-shop_lab_test of lab-001" in out and TOKEN.decode() not in out, out
    # Both profiles read the slot, and an offline call needs no signature, so it can leave the signed live call without a
    # token: the tester is told where the token is added. Failed before: nothing said it.
    assert "after an offline call, add it again for the live call" in out, out
    assert [(e["op"], e["source"]) for e in key_entries()] == [("added", "jwt_tool--juice-shop_lab_test")]
    assert cli.main(["identity", "key", "list", ENGAGEMENT]) == 0
    assert "jwt_tool--juice-shop_lab_test" in capsys.readouterr().out
    # Each in its own words, so which rule refused is seen: the scope lists neither the address nor the name, and a range
    # and an IPv6 address name no slot at all.
    for host, said in (("10.20.0.5", "does not list this target itself"), ("other.lab.test", "does not list this target itself"),
                       ("10.20.0.0/24", "it can name no token slot"), ("2001:db8::5", "it can name no token slot")):
        read, write = os.pipe()
        os.write(write, OTHER + b"\n")
        os.close(write)
        assert cli.main(identity_argv(signed, "add", host, "--key-fd", str(read))) == 2
        err = capsys.readouterr().err
        assert said in err and OTHER.decode() not in err, err
        # Refused before the token is read: the descriptor is still open and unread.
        assert os.read(read, 64) == OTHER + b"\n"
        os.close(read)
    assert cli.main(identity_argv(signed, "remove")) == 0
    assert "removed token" in capsys.readouterr().out
    assert [e["op"] for e in key_entries()] == ["added", "removed"]
    # jwt_tool's slot is no MCP server's: knight mcp key add refuses it, naming the identity command, before the token.
    assert cli.main(add_argv(signed, JWT, "juice-shop", "--key-fd", "0")) == 2
    assert TOKEN_ADD_WORDS in capsys.readouterr().err
    # Each word that names a command for a jwt_tool slot names the identity one, and an MCP slot's the MCP one.
    ours, theirs = "jwt_tool--juice-shop_lab_test", "mcp-call--juice-shop"
    assert (toolkey._adder(ours), toolkey._remover(ours)) == ("knight identity key add", "knight identity key remove")
    assert (toolkey._adder(theirs), toolkey._remover(theirs)) == ("knight mcp key add", "knight mcp key remove")
    assert "mcp and identity lanes" in cli.SLOTS_ELSEWHERE


TOKEN_ADD_WORDS = "jwt_tool's token slot is bound to a target: knight identity key add keeps it"


def test_the_add_command_refuses_a_server_the_signed_scope_does_not_list(signed, no_terminal, capsys):
    for server in ("elsewhere", "reports-two"):
        # Refused before the key is asked for: no terminal is read and the descriptor stays open and unread.
        read, write = os.pipe()
        os.write(write, TOKEN + b"\n")
        os.close(write)
        assert cli.main(add_argv(signed, FUZZ, server, "--key-fd", str(read))) == 2
        captured = capsys.readouterr()
        assert f"slot mcp-fuzz--{server}" in captured.err and "does not list" in captured.err, captured.err
        assert os.read(read, 64) == TOKEN + b"\n"
        os.close(read)
    # A server id the slug cannot hold is refused before the key too, and the id is not repeated.
    assert cli.main(add_argv(signed, FUZZ, "Reports.Elsewhere", "--key-fd", "0")) == 2
    err = capsys.readouterr().err
    assert "server id" in err and "Reports.Elsewhere" not in err
    assert key_entries() == [] and files_under(records.toolkeys_dir(ENGAGEMENT)) == []


def test_a_key_sealed_for_one_slot_does_not_open_as_another_slot_or_engagement(signed, no_terminal, capsys):
    _, _, verified = signed
    assert add_fd(signed, TOKEN, FUZZ, "reports") == 0
    assert add_fd(signed, OTHER, FUZZ, "ledgerline") == 0
    capsys.readouterr()
    a, b = "mcp-fuzz--reports", "mcp-fuzz--ledgerline"
    a_id, b_id = records.tool_key_id(ENGAGEMENT, a), records.tool_key_id(ENGAGEMENT, b)
    now = added_at(b, b_id) + timedelta(seconds=1)
    # Each opens as itself.
    cred = open_now(verified, FUZZ, "reports", now)
    assert (cred.key_id, bytes(cred.key)) == (a_id, TOKEN)
    cred.zero()
    # The ledgerline file moved onto the reports slot: the chain names another key id for the slot, so it is refused
    # before anything opens.
    said = []
    slot_file(a).write_bytes(slot_file(b).read_bytes())
    with pytest.raises(toolkey.ToolKeyError) as exc:
        open_now(verified, FUZZ, "reports", now)
    said.append(str(exc.value))
    assert f"slot {a}" in said[-1] and b_id in said[-1] and a_id in said[-1], said[-1]
    # And when the chain is made to name the moved key id for the slot too, the blob still does not open: its
    # associated data binds the slot it was sealed for.
    audit.append(ENGAGEMENT, "tool_key", {"op": "added", "source": a, "key_id": b_id, "replaced": a_id})
    moved = added_at(a, b_id) + timedelta(seconds=1)
    with pytest.raises(toolkey.ToolKeyError) as exc:
        open_now(verified, FUZZ, "reports", moved)
    said.append(str(exc.value))
    assert "does not open" in said[-1] and f"slot {a}" in said[-1], said[-1]
    # The same file in another engagement, whose chain names it, opens there as nothing either.
    other = dict(verified, engagement="lab-002")
    keystore.ensure("lab-002", scope=other)
    records.write_tool_key("lab-002", a, OTHER)
    slot_file(a, "lab-002").write_bytes(slot_file(b).read_bytes())
    audit.append("lab-002", "tool_key", {"op": "added", "source": a, "key_id": b_id, "replaced": None})
    there = added_at(a, b_id, "lab-002") + timedelta(seconds=1)
    with pytest.raises(toolkey.ToolKeyError) as exc:
        toolkey.open_for_call("lab-002", other, toolkey.PROFILES[0], "reports", there)
    said.append(str(exc.value))
    assert "does not open" in said[-1] and "engagement lab-002" in said[-1], said[-1]
    # A scope for one engagement opens no slot of another.
    with pytest.raises(toolkey.ToolKeyError) as exc:
        toolkey.open_for_call("lab-002", verified, toolkey.PROFILES[0], "reports", there)
    said.append(str(exc.value))
    assert "lab-002" in said[-1] and ENGAGEMENT in said[-1], said[-1]
    # No refusal holds a byte of either token or of a sealed blob.
    blob = slot_file(b).read_bytes().split(b"\n", 1)[1]
    for text in said:
        assert TOKEN.decode() not in text and OTHER.decode() not in text
        assert blob.decode("latin-1") not in text and blob.hex() not in text


def test_a_key_older_than_the_age_cap_is_refused_and_one_inside_it_opens(signed, no_terminal, capsys):
    _, _, verified = signed
    assert add_fd(signed, TOKEN, CALL, "ledgerline") == 0
    capsys.readouterr()
    name = "mcp-call--ledgerline"
    key_id = records.tool_key_id(ENGAGEMENT, name)
    added = added_at(name, key_id)
    # The clock is the caller's: the same slot opens or is refused by the time given alone.
    for seconds in (0, 1, 899):
        cred = open_now(verified, CALL, "ledgerline", added + timedelta(seconds=seconds, microseconds=999999 if seconds == 899 else 0))
        assert (cred.key_id, bytes(cred.key)) == (key_id, TOKEN)
        cred.zero()
        assert bytes(cred.key) == bytes(len(TOKEN))
    for seconds in (900, 901, 86400):
        with pytest.raises(toolkey.ToolKeyError) as exc:
            open_now(verified, CALL, "ledgerline", added + timedelta(seconds=seconds))
        said = str(exc.value)
        assert f"slot {name}" in said and "900 seconds" in said and key_id in said, said
    # A time before the entry that added it is no age Knight can tell: refused.
    with pytest.raises(toolkey.ToolKeyError, match="before the audit chain"):
        open_now(verified, CALL, "ledgerline", added - timedelta(microseconds=1))
    # A clock with no time zone is refused, so a local time never reads as one in UTC.
    with pytest.raises(toolkey.ToolKeyError, match="time zone"):
        open_now(verified, CALL, "ledgerline", added.replace(tzinfo=None) + timedelta(seconds=1))
    # An added entry whose time cannot be read gives no age: refused.
    entries = [dict(e, time="not a time") if e["kind"] == "tool_key" else e for e in audit.entries(ENGAGEMENT)]
    assert toolkey.key_added_at(entries, name, key_id) is None


def test_a_slot_with_no_added_entry_or_a_file_whose_key_id_the_chain_does_not_name_is_refused(signed, no_terminal, capsys):
    _, _, verified = signed
    now = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)
    name = "mcp-fuzz--reports"
    # No file and no entry.
    with pytest.raises(toolkey.ToolKeyError) as exc:
        open_now(verified, FUZZ, "reports", now)
    assert f"keeps no token in slot {name}" in str(exc.value)
    # A file the store wrote with no entry naming it: never used.
    keystore.ensure(ENGAGEMENT, scope=verified)
    filed = records.write_tool_key(ENGAGEMENT, name, TOKEN)
    with pytest.raises(toolkey.ToolKeyError) as exc:
        open_now(verified, FUZZ, "reports", now)
    assert filed in str(exc.value) and "no tool_key entry in the audit chain names" in str(exc.value)
    records.remove_tool_key(ENGAGEMENT, name)
    # An added slot whose file was then written again under a new id the chain does not name.
    assert add_fd(signed, TOKEN) == 0
    capsys.readouterr()
    named = records.tool_key_id(ENGAGEMENT, name)
    again = records.write_tool_key(ENGAGEMENT, name, OTHER)
    when = added_at(name, named) + timedelta(seconds=1)
    with pytest.raises(toolkey.ToolKeyError) as exc:
        open_now(verified, FUZZ, "reports", when)
    assert named in str(exc.value) and again in str(exc.value)
    # A chain that names the slot's key and no file holds it.
    records.remove_tool_key(ENGAGEMENT, name)
    with pytest.raises(toolkey.ToolKeyError) as exc:
        open_now(verified, FUZZ, "reports", when)
    assert named in str(exc.value) and "no key file holds it" in str(exc.value)
    # A slot whose last entry removed it.
    audit.append(ENGAGEMENT, "tool_key", {"op": "removed", "source": name, "key_id": named})
    records.write_tool_key(ENGAGEMENT, name, TOKEN)
    with pytest.raises(toolkey.ToolKeyError, match="no tool_key entry in the audit chain names"):
        open_now(verified, FUZZ, "reports", when)
    # A row that is not one of the table's is refused before anything is read.
    with pytest.raises(toolkey.ToolKeyError, match="not a row of the token table"):
        toolkey.open_for_call(ENGAGEMENT, verified, toolkey.Row("mcp", FUZZ, "definitions"), "reports", when)


def test_add_remove_and_list_write_the_same_two_tool_key_entry_shapes_as_the_osint_commands_and_no_new_field(
    signed, no_terminal, monkeypatch, capsys
):
    path, public, verified = signed
    name = "mcp-fuzz--reports"
    kinds_before = [e["kind"] for e in audit.read(ENGAGEMENT)]
    assert add_fd(signed, TOKEN) == 0
    out = capsys.readouterr().out
    (added,) = key_entries()
    assert added == {"op": "added", "source": name, "key_id": added["key_id"], "replaced": None}
    assert out.strip() == f"stored token {added['key_id']} in slot {name} of {ENGAGEMENT}"
    # A second token for the slot replaces the first and names it, as an osint add does.
    assert add_fd(signed, OTHER) == 0
    capsys.readouterr()
    replaced = key_entries()[-1]
    assert replaced == {"op": "added", "source": name, "key_id": replaced["key_id"], "replaced": added["key_id"]}
    # The live token given again is refused: a second added entry would restart its age.
    assert add_fd(signed, OTHER) == 2
    assert "already keeps this token" in capsys.readouterr().err and len(key_entries()) == 2
    # list prints the slot, the key id and the age, and never a key byte.
    assert cli.main(["mcp", "key", "list", ENGAGEMENT]) == 0
    listed = capsys.readouterr()
    (line,) = listed.out.splitlines()
    assert re.fullmatch(rf"{name}  {replaced['key_id']}  added \d+ seconds ago", line), line
    assert leaked(OTHER, listed.out, listed.err) == [] and leaked(TOKEN, listed.out, listed.err) == []
    when = added_at(name, replaced["key_id"])
    assert toolkey.listing(ENGAGEMENT, when + timedelta(seconds=901)) == [(name, replaced["key_id"], 901, replaced["key_id"])]
    assert cli.main(remove_argv(signed)) == 0
    assert capsys.readouterr().out.strip() == f"removed token {replaced['key_id']} from slot {name} of {ENGAGEMENT}"
    removed = key_entries()[-1]
    assert removed == {"op": "removed", "source": name, "key_id": replaced["key_id"]}
    assert not slot_file(name).exists() and toolkey.listing(ENGAGEMENT, when) == []
    assert cli.main(remove_argv(signed)) == 2
    assert f"keeps no token in slot {name}" in capsys.readouterr().err
    # spend removes the file and writes the same removed shape, once.
    assert add_fd(signed, TOKEN, CALL, "ledgerline") == 0
    capsys.readouterr()
    spent_id = key_entries()[-1]["key_id"]
    fresh = added_at("mcp-call--ledgerline", spent_id) + timedelta(seconds=1)
    toolkey.spend(ENGAGEMENT, "mcp-call--ledgerline", spent_id, fresh)
    assert key_entries()[-1] == {"op": "removed", "source": "mcp-call--ledgerline", "key_id": spent_id}
    assert not slot_file("mcp-call--ledgerline").exists()
    with pytest.raises(toolkey.ToolKeyError, match="spent"):
        toolkey.spend(ENGAGEMENT, "mcp-call--ledgerline", spent_id, fresh)
    assert key_entries()[-1]["op"] == "removed" and len(key_entries()) == 5
    # The osint commands' entries, from the same chain, have the same keys and the same ops.
    monkeypatch.setattr(osint, "broker_map", lambda tool: dict(BROKER) if tool == "crtsh" else None)
    osint_add = ["osint", "key", "add", "--scope", str(path), "--pub", str(public), "--source", "crtsh"]
    assert cli.main([*osint_add, "--key-fd", str(descriptor(OSINT_KEY))]) == 0
    assert cli.main(["osint", "key", "remove", "--scope", str(path), "--pub", str(public), "--source", "crtsh"]) == 0
    capsys.readouterr()
    osint_added, osint_removed = key_entries()[-2:]
    assert set(osint_added) == set(added) == set(replaced) and osint_added["op"] == added["op"]
    assert set(osint_removed) == set(removed) and osint_removed["op"] == removed["op"]
    # No entry kind the osint commands do not write: the mcp commands wrote tool_key entries and the evidence key
    # entry keystore.ensure writes for any first key.
    kinds = [e["kind"] for e in audit.read(ENGAGEMENT)][len(kinds_before):]
    assert set(kinds) <= {"tool_key", "evidence_key"} and kinds.count("tool_key") == len(key_entries())
    assert leaked(TOKEN, audit.chain_path(ENGAGEMENT).read_text()) == []
    assert leaked(OTHER, audit.chain_path(ENGAGEMENT).read_text()) == []


# The operator's own knight mcp key add writes no plan reference, so its entry
# is a fact to every plan recorded before it, whichever record a claim is checked against.
def test_an_operator_key_add_makes_a_recorded_plan_stale_and_carries_no_plan_reference(signed, no_terminal, capsys):
    from knight import decision

    audit.append(ENGAGEMENT, "note", {})
    head = audit.read(ENGAGEMENT)[0]
    own = audit.append(ENGAGEMENT, "plan", {"sha256": "a" * 64})
    assert add_fd(signed, TOKEN) == 0
    capsys.readouterr()
    (added,) = key_entries()
    assert "plan" not in added
    later = decision.moved(audit.read(ENGAGEMENT), {"seq": head["seq"], "hash": head["hash"]}, own)
    assert [(e["kind"], e["data"]) for e in later] == [("tool_key", added)]


def test_toolkey_and_osint_read_one_chain_of_tool_key_entries_the_same_way(signed, no_terminal, monkeypatch, capsys):
    t0 = "2026-11-23T10:00:00.000000Z"
    entries = [
        {"kind": "tool_key", "time": t0, "data": {"op": "added", "source": "crtsh", "key_id": "a" * 16, "replaced": None}},
        {"kind": "tool_key", "time": "2026-11-23T10:00:01.500000Z", "data": {"op": "added", "source": "mcp-fuzz--reports", "key_id": "b" * 16, "replaced": None}},
        {"kind": "call_started", "time": t0, "data": {"source": "mcp-fuzz--reports", "op": "removed", "key_id": "b" * 16}},
        {"kind": "tool_key", "time": "garbled", "data": {"op": "added", "source": "mcp-call--ledgerline", "key_id": "c" * 16, "replaced": None}},
        {"kind": "tool_key", "time": t0, "data": {"op": "added", "source": "mcp-fuzz--reports", "key_id": "d" * 16, "replaced": "b" * 16}},
        {"kind": "tool_key", "time": t0, "data": {"op": "removed", "source": "crtsh", "key_id": "a" * 16}},
        {"kind": "tool_key", "time": t0, "data": {"op": "added", "source": 7, "key_id": "e" * 16}},
        {"kind": "tool_key", "time": t0, "data": {"op": "added", "source": "x", "key_id": 7}},
        {"kind": "tool_key", "time": t0, "data": None},
        {"kind": "tool_key", "time": None, "data": {"op": "added", "source": "y", "key_id": "f" * 16}},
        {"kind": "tool_key", "time": t0, "data": {"op": "renamed", "source": "mcp-call--ledgerline", "key_id": "c" * 16}},
        {"kind": "tool_key", "time": "2026-11-23T11:00:00.000000Z", "data": {"op": "added", "source": "mcp-fuzz--reports", "key_id": "b" * 16, "replaced": "d" * 16}},
        {"kind": "tool_key", "time": t0, "data": {"op": "removed", "source": "never-added", "key_id": "0" * 16}},
    ]
    assert toolkey.live_keys(entries) == osint.live_keys(entries)
    assert toolkey.live_keys(entries) == {"mcp-fuzz--reports": "b" * 16, "mcp-call--ledgerline": "c" * 16, "y": "f" * 16}
    pairs = {(d.get("source"), d.get("key_id")) for e in entries if isinstance(d := e.get("data"), dict)}
    pairs |= {("crtsh", "b" * 16), ("mcp-fuzz--reports", "z" * 16), ("absent", "a" * 16)}
    for source, key_id in sorted(pairs, key=repr):
        assert toolkey.key_added_at(entries, source, key_id) == osint.key_added_at(entries, source, key_id), (source, key_id)
    # The first entry that added a key id is its time, as osint counts it.
    assert toolkey.key_added_at(entries, "mcp-fuzz--reports", "b" * 16) == datetime(2026, 11, 23, 10, 0, 1, 500000, tzinfo=UTC)
    assert toolkey.TOOL_KEY_ENTRY == osint.TOOL_KEY_ENTRY
    # And on a real chain both commands wrote.
    monkeypatch.setattr(osint, "broker_map", lambda tool: dict(BROKER) if tool == "crtsh" else None)
    path, public, _ = signed
    assert add_fd(signed, TOKEN) == 0 and add_fd(signed, OTHER, CALL, "ledgerline") == 0
    assert cli.main(["osint", "key", "add", "--scope", str(path), "--pub", str(public), "--source", "crtsh",
                     "--key-fd", str(descriptor(OSINT_KEY))]) == 0
    assert cli.main(remove_argv(signed)) == 0
    capsys.readouterr()
    real = audit.entries(ENGAGEMENT)
    assert toolkey.live_keys(real) == osint.live_keys(real) == osint.stored_keys(ENGAGEMENT)
    assert set(toolkey.live_keys(real)) == {"mcp-call--ledgerline", "crtsh"}
    for source, key_id in toolkey.live_keys(real).items():
        assert toolkey.key_added_at(real, source, key_id) == osint.key_added_at(real, source, key_id) is not None


def test_osint_key_list_and_doctor_still_work_when_the_chain_holds_an_mcp_slot(signed, no_terminal, monkeypatch, capsys):
    monkeypatch.setattr(osint, "broker_map", lambda tool: dict(BROKER) if tool == "crtsh" else None)
    path, public, _ = signed
    assert add_fd(signed, TOKEN) == 0
    assert cli.main(["osint", "key", "add", "--scope", str(path), "--pub", str(public), "--source", "crtsh",
                     "--key-fd", str(descriptor(OSINT_KEY))]) == 0
    capsys.readouterr()
    crtsh = osint.stored_keys(ENGAGEMENT)["crtsh"]
    assert cli.main(["osint", "key", "list", ENGAGEMENT]) == 0
    listed = capsys.readouterr()
    out = listed.out
    # The osint list holds the osint key alone: the token slot is no osint source, and the list says where slots are.
    assert out.splitlines() == [f"crtsh  {crtsh}"]
    assert not [line for line in out.splitlines() if toolkey.is_slot(line.split()[0])]
    assert listed.err.splitlines() == [cli.SLOTS_ELSEWHERE]
    assert leaked(TOKEN, out, listed.err) == []
    # The broker keys row reads the same chain: the mcp slot is no keyed osint source, and a fresh key is due for
    # nothing, so the row stays OK.
    row = doctor.broker_keys()
    assert row.status == doctor.OK, row.detail
    # The mcp list shows the mcp slot alone.
    assert cli.main(["mcp", "key", "list", ENGAGEMENT]) == 0
    assert [line.split()[0] for line in capsys.readouterr().out.splitlines()] == ["mcp-fuzz--reports"]


@pytest.mark.parametrize("table", ["both rows", "no row", "the call_token row alone"])
@pytest.mark.parametrize("days", [61, 91])
def test_doctor_names_no_aged_token_slot_as_an_osint_key_and_still_names_the_aged_osint_key(signed, no_terminal, monkeypatch, capsys, days, table):
    # A token slot past the osint warn or max age is no osint key, so the broker keys row does not tell the
    # operator to replace it with the osint command. An osint key of the same age is still named, so the row reads.
    # The skip holds whatever the token table holds when doctor runs: the owner's veto (no row) or a dropped row leaves
    # the slot on the chain, and it is still no osint source (the skip asked the table).
    monkeypatch.setattr(osint, "broker_map", lambda tool: dict(BROKER) if tool == "crtsh" else None)
    path, public, _ = signed
    assert add_fd(signed, TOKEN) == 0
    assert cli.main(["osint", "key", "add", "--scope", str(path), "--pub", str(public), "--source", "crtsh",
                     "--key-fd", str(descriptor(OSINT_KEY))]) == 0
    capsys.readouterr()
    (name,) = toolkey.live_keys(audit.entries(ENGAGEMENT)).keys() - {"crtsh"}
    assert name == "mcp-fuzz--reports"
    added = added_at(name, toolkey.live_keys(audit.entries(ENGAGEMENT))[name])
    rows = {"both rows": toolkey.PROFILES, "no row": (),
            "the call_token row alone": tuple(r for r in toolkey.PROFILES if r.profile == "call_token")}[table]
    monkeypatch.setattr(toolkey, "PROFILES", rows)
    problems = doctor._broker_problems(ENGAGEMENT, audit.entries(ENGAGEMENT), added + timedelta(days=days), {})
    named = [p for p in problems if name in p]
    assert named == [], named
    assert [p for p in problems if "source crtsh" in p], problems
    if table == "no row":
        # What known-gaps.md says of the veto: no mcp command names the slot left on the chain, and the osint list prints it.
        assert cli.main(["mcp", "key", "list", ENGAGEMENT]) == 0
        assert capsys.readouterr().out == ""
        assert cli.main(["osint", "key", "list", ENGAGEMENT]) == 0
        assert name in capsys.readouterr().out
        with pytest.raises(toolkey.ToolKeyError, match="keeps no token slot"):
            toolkey.remove(ENGAGEMENT, FUZZ, "reports", signed[2])


def test_the_add_command_reads_the_key_from_a_descriptor_or_a_terminal_only_and_prints_no_key(signed, monkeypatch, capsys):
    name = "mcp-fuzz--reports"
    # From a descriptor, with no terminal: the descriptor is read and closed, standard input and getpass never are.
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    monkeypatch.setattr(getpass, "getpass", _never_getpass)
    fd = descriptor(TOKEN + b"\n")
    assert cli.main(add_argv(signed, FUZZ, "reports", "--key-fd", str(fd))) == 0
    with pytest.raises(OSError):
        os.fstat(fd)
    captured = capsys.readouterr()
    (entry,) = key_entries()
    # The token is where it must be, so its absence below is no accident.
    assert records.open_tool_key(ENGAGEMENT, name) == (entry["key_id"], bytearray(TOKEN))
    assert leaked(TOKEN, captured.out, captured.err, audit.chain_path(ENGAGEMENT).read_text()) == [], "the token leaked"
    # A control that prints the token fails the same search.
    print(TOKEN.decode())
    control = capsys.readouterr()
    assert leaked(TOKEN, control.out, control.err) == ["text 0"]
    # On a terminal, with echo off.
    asked = []

    def typed(prompt="Password: ", stream=None):
        asked.append(prompt)
        return OTHER.decode()

    monkeypatch.setattr(sys, "stdin", _Stdin(tty=True))
    monkeypatch.setattr(getpass, "getpass", typed)
    assert cli.main(add_argv(signed, CALL, "ledgerline")) == 0
    captured = capsys.readouterr()
    assert asked == ["API key for mcp-call--ledgerline (not shown): "]
    assert records.open_tool_key(ENGAGEMENT, "mcp-call--ledgerline")[1] == bytearray(OTHER)
    assert leaked(OTHER, captured.out, captured.err, audit.chain_path(ENGAGEMENT).read_text()) == []

    # A terminal that cannot turn echo off is refused before the token shows.
    def echoing(prompt="Password: ", stream=None):
        warnings.warn("Can not control echo on the terminal.", getpass.GetPassWarning, stacklevel=2)
        return TOKEN.decode()

    monkeypatch.setattr(getpass, "getpass", echoing)
    assert cli.main(add_argv(signed, CALL, "reports")) == 2
    assert "cannot turn echo off" in capsys.readouterr().err
    # No terminal and no descriptor: refused, and no environment variable is read for the token.
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    monkeypatch.setattr(getpass, "getpass", _never_getpass)
    for env in ("KNIGHT_API_KEY", "KNIGHT_MCP_TOKEN", "KNIGHT_TOKEN", "MCP_TOKEN"):
        monkeypatch.setenv(env, TOKEN.decode())
    assert cli.main(add_argv(signed, CALL, "reports")) == 2
    assert "a key never comes from the command line or the environment" in capsys.readouterr().err
    assert not slot_file("mcp-call--reports").exists()
    # No option takes the token, and a token given as a word is never repeated.
    for words in (["--key", TOKEN.decode()], [f"--token={TOKEN.decode()}"], [TOKEN.decode()]):
        with pytest.raises(SystemExit) as exc:
            cli.main(add_argv(signed, CALL, "reports", *words))
        assert exc.value.code == 2
        captured = capsys.readouterr()
        assert UNKNOWN_WORDS in captured.err and leaked(TOKEN, captured.out, captured.err) == []
    for argv in (["mcp", TOKEN.decode()], ["mcp", "key", TOKEN.decode()], ["mcp", "key", "list", ENGAGEMENT, TOKEN.decode()],
                 [*remove_argv(signed), "--key", TOKEN.decode()]):
        with pytest.raises(SystemExit):
            cli.main(argv)
        captured = capsys.readouterr()
        assert UNKNOWN_WORDS in captured.err and leaked(TOKEN, captured.out, captured.err) == [], argv
    assert len(key_entries()) == 2


def test_the_add_command_refuses_a_key_records_check_key_refuses_in_fixed_words(signed, no_terminal, capsys):
    refused = {
        b"short-token-1": "shorter than 16 bytes",
        b"knightmcptoken+plus5a8d2c": "plus sign",  # gitleaks:allow
        b"knightmcptoken quote\"7b3e": "byte outside printable ASCII",  # gitleaks:allow
        b'knightmcptoken"quote7b3e91': "quote",  # gitleaks:allow
        b"knightmcptoken[bracket]0c1": "square bracket",  # gitleaks:allow
        b"knightmcptoken\\slash44e0a": "backslash",  # gitleaks:allow
        b"k" * 4097: "longer than 4096 bytes",
        b"knightmcptoken\x7fdel2f9a3b1": "outside printable ASCII",  # gitleaks:allow
    }
    for key, words in refused.items():
        assert add_fd(signed, key) == 2, key
        captured = capsys.readouterr()
        assert words in captured.err and "mcp-fuzz--reports" in captured.err and f"engagement {ENGAGEMENT}" in captured.err, captured.err
        assert key.decode("latin-1") not in captured.err + captured.out
    assert key_entries() == [] and files_under(records.toolkeys_dir(ENGAGEMENT)) == []


def test_an_empty_table_refuses_every_add_and_every_open(signed, no_terminal, monkeypatch, capsys):
    _, _, verified = signed
    assert add_fd(signed, TOKEN) == 0
    capsys.readouterr()
    name = "mcp-fuzz--reports"
    key_id = records.tool_key_id(ENGAGEMENT, name)
    row = toolkey.PROFILES[0]
    now = added_at(name, key_id) + timedelta(seconds=1)
    open_now(verified, FUZZ, "reports", now).zero()
    # The owner's veto is one edit: no row, no token.
    monkeypatch.setattr(toolkey, "PROFILES", ())
    for tool, server in ((FUZZ, "reports"), (CALL, "ledgerline")):
        assert add_fd(signed, OTHER, tool, server) == 2
        assert "keeps no token slot" in capsys.readouterr().err
        with pytest.raises(toolkey.ToolKeyError, match="keeps no token slot"):
            toolkey.slot(tool, server, verified)
    with pytest.raises(toolkey.ToolKeyError, match="not a row of the token table"):
        toolkey.open_for_call(ENGAGEMENT, verified, row, "reports", now)
    assert toolkey.row("mcp", FUZZ, "audience") is None
    assert len(key_entries()) == 1 and records.tool_key_id(ENGAGEMENT, name) == key_id


def _verbs(parser: argparse.ArgumentParser, at: tuple[str, ...] = ()) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    found: dict[tuple[str, ...], argparse.ArgumentParser] = {}
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, sub in action.choices.items():
                found[(*at, name)] = sub
                found |= _verbs(sub, (*at, name))
    return found


def test_the_mcp_key_verbs_and_the_two_token_profiles_reach_no_planner_surface_and_name_no_attack_list():
    # The verbs K1 adds print slot names, key ids and ages to the operator's terminal and nothing else.
    # The profile half (the two token profiles carry atlas and no attack list) runs in K3, when their files land.
    verbs = _verbs(cli.build_parser())
    mcp = sorted(path for path in verbs if path[0] == "mcp")
    assert mcp == [("mcp",), ("mcp", "key"), ("mcp", "key", "add"), ("mcp", "key", "list"), ("mcp", "key", "remove")]
    options = {o for action in verbs[("mcp", "key", "add")]._actions for o in action.option_strings}
    assert options == {"-h", "--help", "--scope", "--pub", "--tool", "--server", "--key-fd"}
    assert {o for action in verbs[("mcp", "key", "remove")]._actions for o in action.option_strings} == {
        "-h", "--help", "--scope", "--pub", "--tool", "--server"}
    # Every parser under knight mcp refuses without repeating a word (cli._OsintParser).
    assert all(isinstance(verbs[path], cli._OsintParser) for path in mcp)
    # The handlers and the module name no planner surface, and the module imports records, audit, keystore, broker,
    # scope and the standard library alone: never osint or run, which would be a cycle, and no network library. Scope
    # is imported so that _obtain_name reads a label's secrets entry by scope.obtain_entry; scope names
    # none of toolkey, osint or run in its imports, so it brings no cycle either.
    for code in (inspect.getsource(cli._mcp_key_add), inspect.getsource(cli._mcp_key_list),
                 inspect.getsource(cli._mcp_key_remove), inspect.getsource(toolkey)):
        assert not SURFACES.search(code), SURFACES.search(code)
    tree = ast.parse(inspect.getsource(toolkey))
    knight_imports, other = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "knight":
            knight_imports |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0 and node.module
            other.add(node.module.split(".")[0])
        elif isinstance(node, ast.Import):
            other |= {alias.name.split(".")[0] for alias in node.names}
    assert knight_imports == {"records", "audit", "keystore", "broker", "scope"}
    from knight import scope

    for node in ast.walk(ast.parse(inspect.getsource(scope))):
        if isinstance(node, ast.ImportFrom):
            assert not {node.module, *(f"{node.module}.{a.name}" for a in node.names)} & {
                "knight.toolkey", "knight.osint", "knight.run"}, ast.dump(node)
        elif isinstance(node, ast.Import):
            assert not {a.name for a in node.names} & {"knight.toolkey", "knight.osint", "knight.run"}, ast.dump(node)
    assert other <= set(sys.stdlib_module_names) - {"socket", "http", "urllib", "ssl", "subprocess", "ftplib", "smtplib"}, other
    assert "print(" not in inspect.getsource(toolkey) and "eventlog" not in inspect.getsource(toolkey)
    # The profile half, since K3 and K4: each token profile carries an ATLAS id and no attack list and is on no
    # advisor menu.
    from knight import advisor, profile

    for row in toolkey.PROFILES:
        loaded = profile.load(row.lane, row.tool, catalog_profile=row.profile)
        if row.lane == "mcp":
            assert loaded.attack == () and loaded.atlas == ("AML.T0053",) and "attack" not in loaded.data, row
        else:
            # jwt_tool's are no AI work: ATT&CK's Use Alternate Authentication Material,
            # Application Access Token, for the live one and its Brute Force, Password Cracking for the offline one, and
            # no ATLAS id.
            named = {"live": ("T1550.001",), "offline": ("T1110.002",)}[row.profile]
            assert (row.lane, loaded.attack, loaded.atlas) == ("identity", named, ()), row
    assert not [m for m in advisor.menu() if (m["tool"], m["profile"]) in {(row.tool, row.profile) for row in toolkey.PROFILES}]
    assert (ROOT / "profiles" / "mcp" / "mcp-call.call_token.yaml").is_file()


# toolkey.PATH names this route, so one token's whole way, from the add
# command to the zeroes after its call, is recorded step by step here, and the steps the code takes must be PATH's, in
# PATH's order. The call runs through run.execute on the stand-in backend with the stand-in audience profile of
# tests/test_run.py. It failed before K2: run.py opened no token, spent none and scanned nothing.
def test_the_path_the_comment_names_is_the_path_the_code_takes(token_world, monkeypatch, capsys):
    from knight import container, run

    world = token_world
    # The fixture's own add went through toolkey.add alone; the recorded path starts again at the command.
    toolkey.remove(ENGAGEMENT, FUZZ, "reports", world.signed)
    seen: list[int] = []

    def step(index: int) -> None:
        if index not in seen:
            seen.append(index)

    def recorded(module, name, index, when=lambda *a, **k: True):
        real = getattr(module, name)

        def wrapper(*args, **kwargs):
            if when(*args, **kwargs):
                step(index)
            return real(*args, **kwargs)

        monkeypatch.setattr(module, name, wrapper)

    def tool_key(op):
        return lambda engagement, kind, data, **k: kind == toolkey.TOOL_KEY_ENTRY and data.get("op") == op

    recorded(cli, "_mcp_key_add", 0)
    recorded(cli, "_tool_key_input", 1)
    recorded(toolkey, "add", 2)
    recorded(records, "write_tool_key", 3)
    recorded(audit, "append", 4, tool_key("added"))
    recorded(run, "token_route", 5, lambda prof, *a, **k: prof.credential_delivery == "stdin")
    recorded(toolkey, "open_for_call", 6)
    recorded(records, "open_tool_key", 7)
    recorded(run, "token_watch", 8)
    # run._execute hands box.run the opened credential; the stand-in backend's run is where that hand-over shows.
    recorded(world.fake, "run", 9, lambda *a, **k: isinstance(k.get("credential"), broker.Credential))
    # The commit's append of the call's start, whose check spends the token and whose write carries its removed entry.
    recorded(audit, "append", 10, lambda engagement, kind, data, **k: kind == audit.CALL_STARTED and k.get("lead") is not None)
    recorded(toolkey, "spend_at_commit", 11)
    recorded(records, "remove_tool_key", 12)
    recorded(container, "key_feed", 13)
    recorded(broker.Credential, "zero", 14)
    recorded(run, "token_in_output", 15)
    recorded(run, "zero_token", 16)
    path, public = world.path, world.public
    fd = descriptor(TOKEN + b"\n")
    assert cli.main(["mcp", "key", "add", "--scope", str(path), "--pub", str(public), "--tool", FUZZ, "--server", "reports", "--key-fd", str(fd)]) == 0
    capsys.readouterr()
    result = run.execute(world.call(), world.signed, world.public)
    assert result.status == "done", (result.reasons, result.detail)
    assert [toolkey.PATH[i] for i in seen] == list(toolkey.PATH)


# --- the token's route, a first round of fixes ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("refusal", [audit.AuditError("the stand-in chain refused the entry"), audit.LockTimeout("the stand-in lock stayed held")],
                         ids=["audit-error", "lock-timeout"])
def test_an_add_whose_added_entry_the_chain_refuses_leaves_no_key_file_and_no_entry(signed, no_terminal, monkeypatch, capsys, refusal):
    _, _, verified = signed
    real = audit.append

    def append(engagement, kind, data, **kwargs):
        if kind == toolkey.TOOL_KEY_ENTRY and data.get("op") == "added":
            raise refusal
        return real(engagement, kind, data, **kwargs)

    monkeypatch.setattr(audit, "append", append)
    if isinstance(refusal, audit.LockTimeout):
        # A lock that stayed held passes through as itself, for the caller to class infra_transient.
        with pytest.raises(audit.LockTimeout, match="the stand-in lock stayed held"):
            toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(TOKEN), verified)
    else:
        assert add_fd(signed, TOKEN) == 2
        err = capsys.readouterr().err
        assert "slot mcp-fuzz--reports" in err and "refused the added entry" in err, err
        with pytest.raises(toolkey.ToolKeyError, match="refused the added entry"):
            toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(TOKEN), verified)
    # The sealed file the add wrote first is gone, and the chain names no token of the slot.
    assert files_under(records.toolkeys_dir(ENGAGEMENT)) == [] and key_entries() == []
    assert records.tool_key_id(ENGAGEMENT, "mcp-fuzz--reports") is None


def _timed(real_chain, when):
    """A _chain stand-in that gives the engagement's verified entries with each tool_key entry's time set to `when`."""
    return lambda engagement: [dict(e, time=when) if e["kind"] == toolkey.TOOL_KEY_ENTRY else e for e in real_chain(engagement)]


def test_a_garbled_added_time_or_a_chain_that_does_not_verify_opens_no_token_and_list_says_so(signed, no_terminal, monkeypatch, capsys):
    _, _, verified = signed
    assert add_fd(signed, TOKEN) == 0
    capsys.readouterr()
    name = "mcp-fuzz--reports"
    key_id = records.tool_key_id(ENGAGEMENT, name)
    now = added_at(name, key_id) + timedelta(seconds=1)
    real_chain = toolkey._chain
    # An added entry whose time cannot be read gives no age, so the token opens for no call.
    monkeypatch.setattr(toolkey, "_chain", _timed(real_chain, "garbled"))
    with pytest.raises(toolkey.ToolKeyError) as exc:
        open_now(verified, FUZZ, "reports", now)
    assert str(exc.value) == (f"the audit chain gives no time key {key_id} of slot {name} in engagement {ENGAGEMENT} was added, "
                              "so its age cannot be told and it is not used")
    assert toolkey.listing(ENGAGEMENT, now) == [(name, key_id, None, key_id)]
    assert cli.main(["mcp", "key", "list", ENGAGEMENT]) == 0
    assert capsys.readouterr().out.splitlines() == [f"{name}  {key_id}  added at a time the audit chain does not give, so it opens for no call"]
    # A chain that does not verify is no record a slot can be read from: refused, with the chain's error as its cause.
    monkeypatch.setattr(toolkey, "_chain", real_chain)
    broken = audit.AuditError("the stand-in chain does not verify")

    def unverified(engagement):
        raise broken

    monkeypatch.setattr(audit, "entries", unverified)
    for attempt in (lambda: open_now(verified, FUZZ, "reports", now), lambda: toolkey.listing(ENGAGEMENT, now)):
        with pytest.raises(toolkey.ToolKeyError, match=f"the audit chain of engagement {ENGAGEMENT} does not verify") as exc:
            attempt()
        assert exc.value.__cause__ is broken
    assert records.tool_key_id(ENGAGEMENT, name) == key_id


def test_list_names_a_token_past_the_age_cap_and_refuses_a_clock_with_no_time_zone(signed, no_terminal, monkeypatch, capsys):
    assert add_fd(signed, TOKEN) == 0
    capsys.readouterr()
    name = "mcp-fuzz--reports"
    key_id = records.tool_key_id(ENGAGEMENT, name)
    old = (datetime.now(UTC) - timedelta(seconds=toolkey.MAX_AGE_SECONDS + 100)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    monkeypatch.setattr(toolkey, "_chain", _timed(toolkey._chain, old))
    assert cli.main(["mcp", "key", "list", ENGAGEMENT]) == 0
    (line,) = capsys.readouterr().out.splitlines()
    assert re.fullmatch(rf"{name}  {key_id}  added \d+ seconds ago, past the 900 second cap, so it opens for no call", line), line
    with pytest.raises(toolkey.ToolKeyError, match="the clock given has no time zone"):
        toolkey.listing(ENGAGEMENT, datetime.now(UTC).replace(tzinfo=None))


def test_list_names_a_slot_whose_file_is_gone_or_holds_another_key_as_opening_for_no_call(signed, no_terminal, capsys):
    # List read the chain alone, so a slot whose file was removed under it, holds another key or cannot
    # be read printed an age as if it were usable, while ready refuses every call to it. It failed before the fix:
    # each line below printed "added N seconds ago" and listing gave no file key id.
    _, _, verified = signed
    assert add_fd(signed, TOKEN) == 0
    capsys.readouterr()
    name = "mcp-fuzz--reports"
    key_id = records.tool_key_id(ENGAGEMENT, name)
    when = added_at(name, key_id) + timedelta(seconds=1)
    # A file that holds the chain's key: listed with its age, as before.
    assert toolkey.listing(ENGAGEMENT, when) == [(name, key_id, 1, key_id)]

    def listed() -> str:
        # The list and a call agree: each slot below is one that ready refuses.
        with pytest.raises(toolkey.ToolKeyError):
            toolkey.ready(ENGAGEMENT, verified, toolkey.PROFILES[0], "reports", when)
        assert cli.main(["mcp", "key", "list", ENGAGEMENT]) == 0
        out = capsys.readouterr()
        assert leaked(TOKEN, out.out, out.err) == [] and leaked(OTHER, out.out, out.err) == []
        (line,) = out.out.splitlines()
        return line

    # The file removed under the slot, as a crash between a spend's unlink and its entry would leave it.
    records.remove_tool_key(ENGAGEMENT, name)
    assert toolkey.listing(ENGAGEMENT, when) == [(name, key_id, 1, None)]
    assert listed() == f"{name}  {key_id}  no key file Knight can read holds it, so it opens for no call"
    # The file written again under another key id the chain does not name, as an add whose entry failed would leave it.
    other = records.write_tool_key(ENGAGEMENT, name, OTHER)
    assert other != key_id
    assert toolkey.listing(ENGAGEMENT, when) == [(name, key_id, 1, other)]
    assert listed() == f"{name}  {key_id}  its key file holds key {other}, so it opens for no call"
    # A file that is no sealed key file cannot be read, and the list still prints every slot rather than fail.
    slot_file(name).write_bytes(b"not a sealed key file\n")
    assert toolkey.listing(ENGAGEMENT, when) == [(name, key_id, 1, None)]
    assert listed() == f"{name}  {key_id}  no key file Knight can read holds it, so it opens for no call"


def test_remove_on_a_closed_engagement_and_spend_with_a_bad_slot_or_key_id_are_refused_and_nothing_moves(signed, no_terminal, monkeypatch, capsys):
    _, _, verified = signed
    assert add_fd(signed, TOKEN) == 0
    capsys.readouterr()
    name = "mcp-fuzz--reports"
    key_id = records.tool_key_id(ENGAGEMENT, name)
    fresh = added_at(name, key_id) + timedelta(seconds=1)
    before = key_entries()
    # A slot name that is no slot of the table, or a key id that is not 16 lower-case hexadecimal digits, is refused
    # before anything is read, and the value given is not repeated.
    for given in ("mcp-scan--reports", "mcp-fuzz--Reports", "mcp-fuzz", "reports", "", 7, None):
        with pytest.raises(toolkey.ToolKeyError) as exc:
            toolkey.spend(ENGAGEMENT, given, key_id, fresh)
        assert str(exc.value) == f"engagement {ENGAGEMENT}: the slot given is no slot of the token table, so nothing is spent"
    # The capital stands for itself: an id drawn as digits alone is the same in capitals.
    for given in ("A" + key_id[1:], key_id[:-1], key_id + "0", "g" * 16, "", 7, None):
        with pytest.raises(toolkey.ToolKeyError) as exc:
            toolkey.spend(ENGAGEMENT, name, given, fresh)
        assert str(exc.value) == (f"engagement {ENGAGEMENT} slot {name}: the key id given is not 16 lower-case hexadecimal "
                                  "digits, so nothing is spent")
    # A well formed key id the slot's file does not hold spends nothing either.
    with pytest.raises(toolkey.ToolKeyError, match=f"holds key {key_id}, and the call opened key {'0' * 16}"):
        toolkey.spend(ENGAGEMENT, name, "0" * 16, fresh)
    # A closed engagement removes no token: close took its store.
    monkeypatch.setattr(audit, "marker_there", lambda engagement: True)
    with pytest.raises(toolkey.ToolKeyError, match=f"engagement {ENGAGEMENT} is closed"):
        toolkey.remove(ENGAGEMENT, FUZZ, "reports", verified)
    assert records.tool_key_id(ENGAGEMENT, name) == key_id and key_entries() == before


def test_an_add_over_a_slot_file_that_does_not_open_replaces_it(signed, no_terminal, capsys):
    _, _, verified = signed
    assert add_fd(signed, TOKEN) == 0
    capsys.readouterr()
    name = "mcp-fuzz--reports"
    first = records.tool_key_id(ENGAGEMENT, name)
    # The sealed blob's last byte changed: its tag fails, so it holds no token add can compare, and the same token given
    # again is a new token for the slot.
    raw = bytearray(slot_file(name).read_bytes())
    raw[-1] ^= 0x01
    slot_file(name).write_bytes(bytes(raw))
    with pytest.raises(records.RecordError):
        records.open_tool_key(ENGAGEMENT, name)
    assert add_fd(signed, TOKEN) == 0
    capsys.readouterr()
    replaced = key_entries()[-1]
    assert replaced == {"op": "added", "source": name, "key_id": replaced["key_id"], "replaced": first}
    assert replaced["key_id"] != first and records.open_tool_key(ENGAGEMENT, name) == (replaced["key_id"], bytearray(TOKEN))


def test_the_add_help_names_each_tool_of_the_table_and_says_the_slot_is_for_the_server_the_token_was_made_for(monkeypatch):
    # The --tool help is built from the token table, so a row added to it is named without a second edit.
    monkeypatch.setattr(toolkey, "PROFILES", (*toolkey.PROFILES, toolkey.Row("mcp", "mcp-probe", "audience")))
    verbs = _verbs(cli.build_parser())
    helps = {o: action.help for action in verbs[("mcp", "key", "add")]._actions for o in action.option_strings}
    # A target-bound tool's slot is a target's, so knight identity key takes it and this help leaves it out.
    assert all(each.tool in helps["--tool"] for each in toolkey.PROFILES if each.tool not in toolkey.TARGET_BOUND), helps["--tool"]
    assert not any(tool in helps["--tool"] for tool in toolkey.TARGET_BOUND), helps["--tool"]
    # The slot is bound to the server the token was made for, which the call's foreign_server input names; for an
    # audience token that is another server than the one the call reaches.
    assert helps["--server"] == "the mcp_servers id the token was made for, as the call's foreign_server input will name it"
    doc = toolkey.__doc__ or ""
    assert "Each takes a token the operator supplies for one call against one server." not in doc
    assert "foreign_server" in doc and "mcp_server_ref" in doc


# --- the token's route, a second round of fixes ---------------------------------------------------------------------------------------


def _put_back(name: str, raw: bytes) -> None:
    """Write `raw` as the slot's key file again, owner-only, as a backup restored or a lost race would."""
    fd = os.open(slot_file(name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(raw)


def test_a_spend_of_a_key_the_chain_already_names_spent_is_refused_even_when_its_file_is_back(signed, no_terminal, capsys):
    assert add_fd(signed, TOKEN) == 0
    capsys.readouterr()
    name = "mcp-fuzz--reports"
    key_id = records.tool_key_id(ENGAGEMENT, name)
    kept = slot_file(name).read_bytes()
    fresh = added_at(name, key_id) + timedelta(seconds=1)
    toolkey.spend(ENGAGEMENT, name, key_id, fresh)
    # The spent key's sealed file is back under its name: its key id is the one the call opened, and the chain's last
    # entry for the slot removed it, so a second call cannot spend it.
    _put_back(name, kept)
    assert records.tool_key_id(ENGAGEMENT, name) == key_id
    with pytest.raises(toolkey.ToolKeyError) as exc:
        toolkey.spend(ENGAGEMENT, name, key_id, fresh)
    assert str(exc.value) == (f"the audit chain does not name key {key_id} as the live token of slot {name} of engagement "
                              f"{ENGAGEMENT}, so nothing is spent")
    assert key_entries() == [key_entries()[0], {"op": "removed", "source": name, "key_id": key_id}]
    assert records.tool_key_id(ENGAGEMENT, name) == key_id


def test_an_add_that_lands_between_a_spends_id_check_and_its_unlink_is_refused_and_no_entry_names_its_key(signed, no_terminal, capsys, monkeypatch):
    import threading

    _, _, verified = signed
    assert add_fd(signed, TOKEN) == 0
    capsys.readouterr()
    name = "mcp-fuzz--reports"
    key_id = records.tool_key_id(ENGAGEMENT, name)
    fresh = added_at(name, key_id) + timedelta(seconds=1)
    # The add read its writer card before the spend began, so its write needs no read of the chain.
    card = records.queue_card(ENGAGEMENT)
    monkeypatch.setattr(records, "_tool_card", lambda engagement, source: card)
    parked, go, written = threading.Event(), threading.Event(), threading.Event()
    real_write, real_remove = records.write_tool_key, records.remove_tool_key
    wrote: list[str] = []

    def write_later(engagement, source, key):
        parked.set()
        assert go.wait(10), "the spend never reached its unlink"
        try:
            wrote.append(real_write(engagement, source, key))
            return wrote[-1]
        finally:
            written.set()

    def remove_after_the_add(engagement, source):
        # The spend has checked the slot's key id; the add writes its file now, before the unlink.
        go.set()
        assert written.wait(10), "the add never wrote its file"
        return real_remove(engagement, source)

    monkeypatch.setattr(records, "write_tool_key", write_later)
    outcome: list[BaseException | str] = []

    def add_other():
        try:
            outcome.append(toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(OTHER), verified))
        except BaseException as exc:  # noqa: BLE001 - the test reads what the thread raised
            outcome.append(exc)

    thread = threading.Thread(target=add_other)
    thread.start()
    try:
        assert parked.wait(10), "the add never reached its write"
        monkeypatch.setattr(records, "remove_tool_key", remove_after_the_add)
        toolkey.spend(ENGAGEMENT, name, key_id, fresh)
    finally:
        go.set()
        thread.join(10)
    assert not thread.is_alive()
    (added_id,) = wrote
    # The spend spent the key the chain named; the add's file went with the unlink, so its entry is refused and no
    # entry names its key: the chain and the store agree that the slot keeps no token.
    (refused,) = outcome
    assert isinstance(refused, toolkey.ToolKeyError), refused
    assert str(refused) == (f"engagement {ENGAGEMENT} slot {name}: its key file changed while key {added_id} was added, "
                            "so no entry names it; add the token again")
    assert [(e["op"], e["key_id"]) for e in key_entries()] == [("added", key_id), ("removed", key_id)]
    assert records.tool_key_id(ENGAGEMENT, name) is None
    monkeypatch.setattr(records, "remove_tool_key", real_remove)
    with pytest.raises(toolkey.ToolKeyError, match="keeps no token: it was spent or removed"):
        toolkey.spend(ENGAGEMENT, name, key_id, fresh)


def test_the_stored_token_add_opens_to_compare_is_zeroed_whether_the_add_goes_on_or_is_refused(signed, no_terminal, capsys, monkeypatch):
    _, _, verified = signed
    assert add_fd(signed, TOKEN) == 0
    capsys.readouterr()
    real = records.open_tool_key
    kept: list[bytearray] = []

    def keep(engagement, source):
        key_id, key = real(engagement, source)
        kept.append(key)
        return key_id, key

    monkeypatch.setattr(records, "open_tool_key", keep)
    # A new token over the live slot: the stored one is opened, differs, and is zeroed before the new one is written.
    toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(OTHER), verified)
    assert len(kept) == 1 and all(len(k) > 0 and bytes(k) == bytes(len(k)) for k in kept)
    # The live token given again: the stored one is opened, matches, and is zeroed as the add is refused.
    with pytest.raises(toolkey.ToolKeyError, match="already keeps this token"):
        toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(OTHER), verified)
    assert len(kept) == 2 and all(len(k) > 0 and bytes(k) == bytes(len(k)) for k in kept)


def test_a_key_file_that_opens_as_another_key_id_than_the_chain_names_is_refused_and_its_token_zeroed(signed, no_terminal, capsys, monkeypatch):
    _, _, verified = signed
    assert add_fd(signed, TOKEN) == 0
    capsys.readouterr()
    name = "mcp-fuzz--reports"
    key_id = records.tool_key_id(ENGAGEMENT, name)
    # The pre-check read the file's clear head as the chain's key id; the open then gives another one.
    buf = bytearray(TOKEN)
    monkeypatch.setattr(records, "open_tool_key", lambda engagement, source: ("0" * 16, buf))
    with pytest.raises(toolkey.ToolKeyError) as exc:
        open_now(verified, FUZZ, "reports", added_at(name, key_id) + timedelta(seconds=1))
    assert str(exc.value) == (f"the audit chain names key {key_id} for slot {name} of engagement {ENGAGEMENT}, and its key "
                              "file opened as key 0000000000000000, so it is not used")
    assert len(buf) == len(TOKEN) and bytes(buf) == bytes(len(TOKEN))
    assert TOKEN.decode() not in str(exc.value)


# --- M5 key route: the guard and error paths ---------------------------------------------------------------------------

SLOT = "mcp-fuzz--reports"
# The words a stand-in keystore.scope_refusal gives, so a refusal in exactly these words came from toolkey's own check.
REFUSED_SCOPE = "the signed scope does not name this engagement"


def _stuck(engagement, source):
    raise records.RecordError("the stand-in unlink failed")


def test_the_module_keeps_its_annotations_as_the_text_written():
    # src/knight/toolkey.py imports annotations from __future__, so on Python 3.12 and 3.14 alike no annotation is
    # evaluated: each one stays the text written.
    assert toolkey.Row.__annotations__ == {"lane": "str", "tool": "str", "profile": "str"}
    hints = toolkey.open_for_call.__annotations__
    assert hints["server"] == "object" and hints["return"] == "broker.Credential"
    assert all(isinstance(each, str) for each in hints.values()), hints


def test_the_collections_callable_import_resolves_a_members_type_hints():
    # Under future annotations the Callable import, named by toolkey._append's `then` annotation, is used only in a
    # stringised annotation, so a plain call runs with it deleted. typing.get_type_hints evaluates that string against
    # the module globals, so dropping the import makes _append's hints raise NameError. This kills the import-deletion
    # mutant that no call can.
    hints = get_type_hints(toolkey._append)
    assert "then" in hints and "return" in hints


def test_the_typing_any_import_resolves_a_members_type_hints():
    # As above for the Any import, named by toolkey._engagement's annotation dict[str, Any], which is a string under
    # future annotations, so get_type_hints raises NameError when the import is dropped, and a plain call does not.
    hints = get_type_hints(toolkey._engagement)
    assert hints["return"] is str and "verified_scope" in hints


def test_key_added_at_reports_no_age_at_the_first_match_even_when_its_time_will_not_parse():
    # toolkey.key_added_at reads the first added entry for a (source, key id) and reports no age when its time cannot be
    # read; it does not fall through to a later entry. Two added entries for one (source, key id), the first with a
    # malformed time, pin that: the original returns None at the first match, while dropping the `return None` of
    # key_added_at's except clause continues the loop to the second entry and returns its time. Matches
    # osint.key_added_at.
    source, key_id = "mcp-fuzz--reports", "a" * 16
    entries: list[dict[str, object]] = [
        {"kind": "tool_key", "time": "not a time",
         "data": {"op": "added", "source": source, "key_id": key_id}},
        {"kind": "tool_key", "time": "2026-01-02T03:04:05.000000Z",
         "data": {"op": "added", "source": source, "key_id": key_id}},
    ]
    assert toolkey.key_added_at(entries, source, key_id) is None


def test_a_tool_outside_the_table_is_refused_in_words_that_name_each_tool_of_the_table(signed):
    _, _, verified = signed
    with pytest.raises(toolkey.ToolKeyError, match=FUZZ) as exc:
        toolkey.slot("not-a-real-tool", "reports", verified)
    said = str(exc.value)
    assert CALL in said and "the table is empty" not in said and "not-a-real-tool" not in said, said
    # jwt_tool's two rows name it once.
    assert said == (f"engagement {ENGAGEMENT} keeps no token slot for the tool given: a slot is for a tool of the token "
                    f"table ({FUZZ}, {CALL}, {JWT})")


def test_is_slot_is_false_for_a_name_that_is_no_text_or_is_longer_than_a_slot_name():
    for given in (123, None, b"mcp-fuzz--reports", ["mcp-fuzz--reports"]):
        assert toolkey.is_slot(given) is False, given
    assert toolkey.is_slot("x" * (toolkey.SLOT_MAX + 1)) is False
    # A name of the slot shape is a slot up to SLOT_MAX characters and none past it.
    longest = f"{FUZZ}--" + "a" * (toolkey.SLOT_MAX - len(FUZZ) - 2)
    assert len(longest) == toolkey.SLOT_MAX and toolkey.is_slot(longest) is True
    assert toolkey.is_slot(longest + "a") is False


def test_a_slot_whose_key_file_cannot_be_read_is_refused_in_those_words_and_not_as_an_empty_slot(signed, monkeypatch):
    _, _, verified = signed

    def unreadable(engagement, source):
        raise records.RecordError("the stand-in key file cannot be read")

    monkeypatch.setattr(records, "tool_key_id", unreadable)
    with pytest.raises(toolkey.ToolKeyError, match="its key file cannot be read") as exc:
        toolkey.remove(ENGAGEMENT, FUZZ, "reports", verified)
    assert str(exc.value) == (f"engagement {ENGAGEMENT} slot {SLOT}: its key file cannot be read: the stand-in key file "
                              "cannot be read")
    assert isinstance(exc.value.__cause__, records.RecordError) and key_entries() == []


def test_an_add_under_a_scope_keystore_refuses_is_refused_in_keystores_words_before_any_key_is_made(signed, monkeypatch):
    _, _, verified = signed
    monkeypatch.setattr(keystore, "scope_refusal", lambda engagement, scope: REFUSED_SCOPE)
    with pytest.raises(toolkey.ToolKeyError, match="does not name this engagement") as exc:
        toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(TOKEN), verified)
    # keystore.ensure asks keystore.scope_refusal too, and its refusal would reach the caller inside the add's
    # "nothing was stored" words; the bare words say toolkey.add asked first, before the slot, the token or a key.
    assert str(exc.value) == REFUSED_SCOPE
    assert files_under(records.toolkeys_dir(ENGAGEMENT)) == [] and key_entries() == []


def test_a_remove_under_a_scope_keystore_refuses_is_refused_and_the_token_stays(signed, monkeypatch):
    _, _, verified = signed
    key_id = toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(TOKEN), verified)
    before = key_entries()
    monkeypatch.setattr(keystore, "scope_refusal", lambda engagement, scope: REFUSED_SCOPE)
    with pytest.raises(toolkey.ToolKeyError, match="does not name this engagement") as exc:
        toolkey.remove(ENGAGEMENT, FUZZ, "reports", verified)
    assert str(exc.value) == REFUSED_SCOPE
    assert records.tool_key_id(ENGAGEMENT, SLOT) == key_id and key_entries() == before


def test_an_add_of_a_token_check_key_refuses_is_refused_in_the_adds_words_and_stores_nothing(signed):
    _, _, verified = signed
    with pytest.raises(toolkey.ToolKeyError, match="the token is refused and nothing was stored") as exc:
        toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(b"short-token-1"), verified)
    said = str(exc.value)
    assert said.startswith(f"engagement {ENGAGEMENT} slot {SLOT}: the token is refused and nothing was stored: "), said
    assert "shorter than 16 bytes" in said and "short-token-1" not in said, said
    assert exc.value.__cause__ is None and exc.value.__suppress_context__
    assert files_under(records.toolkeys_dir(ENGAGEMENT)) == [] and key_entries() == []


def test_an_add_whose_engagement_cannot_have_a_writer_card_is_refused_and_stores_nothing(signed, monkeypatch):
    _, _, verified = signed

    def no_card(engagement, *, scope):
        raise keystore.KeystoreError("the stand-in engagement has no writer card")

    monkeypatch.setattr(keystore, "ensure", no_card)
    with pytest.raises(toolkey.ToolKeyError, match="nothing was stored") as exc:
        toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(TOKEN), verified)
    assert str(exc.value) == f"engagement {ENGAGEMENT} slot {SLOT}: nothing was stored: the stand-in engagement has no writer card"
    assert isinstance(exc.value.__cause__, keystore.KeystoreError)
    assert files_under(records.toolkeys_dir(ENGAGEMENT)) == [] and key_entries() == []


def test_an_add_whose_slot_file_holds_another_key_id_at_the_entry_is_refused_and_leaves_that_file(signed, monkeypatch):
    _, _, verified = signed
    real_write = records.write_tool_key
    written: list[str] = []

    def write(engagement, source, key):
        written.append(real_write(engagement, source, key))
        return written[-1]

    monkeypatch.setattr(records, "write_tool_key", write)
    # Under the chain's write lock the slot's file reads as another key id than this add wrote: the file is no longer
    # this add's, so the add is refused and the file is left for whoever holds it.
    monkeypatch.setattr(records, "tool_key_id", lambda engagement, source: "f" * 16)
    with pytest.raises(toolkey.ToolKeyError, match="key file changed") as exc:
        toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(TOKEN), verified)
    (key_id,) = written
    assert key_id != "f" * 16
    assert str(exc.value) == (f"engagement {ENGAGEMENT} slot {SLOT}: its key file changed while key {key_id} was added, "
                              "so no entry names it; add the token again")
    assert slot_file(SLOT).exists() and slot_file(SLOT).read_bytes().startswith(key_id.encode() + b"\n")
    assert key_entries() == []


def _left_behind(key_id: str) -> str:
    """The words a spend or a remove gives when its removed entry is written and the slot's file then stays."""
    return (f"engagement {ENGAGEMENT} slot {SLOT}: key {key_id} is named removed in the audit chain, and its file was "
            "not removed: the stand-in unlink failed; that file opens for no call, and knight mcp key remove clears it")


def test_a_remove_whose_unlink_fails_after_its_entry_says_so_and_a_second_remove_clears_the_file(signed, monkeypatch):
    # The file is removed after the removed entry is written, under the same lock, so an
    # unlink that fails leaves a file the chain names removed. Before, the unlink came first and its failure wrote no
    # entry. The file opens for no call, the refusal says so, and a second remove clears it.
    _, _, verified = signed
    key_id = toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(TOKEN), verified)
    before = key_entries()
    real = records.remove_tool_key
    monkeypatch.setattr(records, "remove_tool_key", _stuck)
    with pytest.raises(toolkey.ToolKeyError) as exc:
        toolkey.remove(ENGAGEMENT, FUZZ, "reports", verified)
    assert str(exc.value) == _left_behind(key_id)
    removed = {"op": "removed", "source": SLOT, "key_id": key_id}
    assert key_entries() == [*before, removed] and records.tool_key_id(ENGAGEMENT, SLOT) == key_id
    row = next(r for r in toolkey.PROFILES if r.tool == FUZZ)
    with pytest.raises(toolkey.ToolKeyError, match="no tool_key entry in the audit chain names it"):
        toolkey.ready(ENGAGEMENT, verified, row, "reports", added_at(SLOT, key_id) + timedelta(seconds=1))
    monkeypatch.setattr(records, "remove_tool_key", real)
    assert toolkey.remove(ENGAGEMENT, FUZZ, "reports", verified) == key_id
    assert records.tool_key_id(ENGAGEMENT, SLOT) is None and key_entries() == [*before, removed, removed]


def test_a_remove_whose_chain_lock_is_held_past_its_wait_removes_nothing(signed, monkeypatch):
    # Remove unlinked the token file before it took the chain lock, so a lock held past its wait left the
    # file gone and the chain naming the token live. The unlink now runs under the lock, after the live check, as
    # spend's does, so a remove that never gets the lock removes nothing.
    import fcntl

    _, _, verified = signed
    key_id = toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(TOKEN), verified)
    before = key_entries()
    kept = slot_file(SLOT).read_bytes()
    monkeypatch.setattr(audit, "LOCK_SECONDS", 0.2)
    # Another writer holds the chain's lock: a second open of the file, locked exclusive, as another process would.
    held = os.open(audit.chain_path(ENGAGEMENT), os.O_RDWR)
    fcntl.flock(held, fcntl.LOCK_EX)
    try:
        with pytest.raises(audit.LockTimeout):
            toolkey.remove(ENGAGEMENT, FUZZ, "reports", verified)
    finally:
        fcntl.flock(held, fcntl.LOCK_UN)
        os.close(held)
    # The file still holds the key, byte for byte, and the chain still names it live: the two agree.
    assert slot_file(SLOT).exists() and slot_file(SLOT).read_bytes() == kept
    assert records.tool_key_id(ENGAGEMENT, SLOT) == key_id
    assert key_entries() == before and toolkey.live_keys(audit.entries(ENGAGEMENT)).get(SLOT) == key_id
    # Once the lock is free the same remove goes through: the file is gone and one removed entry names the key.
    assert toolkey.remove(ENGAGEMENT, FUZZ, "reports", verified) == key_id
    assert records.tool_key_id(ENGAGEMENT, SLOT) is None and not slot_file(SLOT).exists()
    assert key_entries() == [*before, {"op": "removed", "source": SLOT, "key_id": key_id}]


@pytest.mark.parametrize("under_lock", [None, "f" * 16], ids=["file-gone", "file-changed"])
def test_a_remove_whose_slot_file_moved_before_it_took_the_lock_removes_nothing(signed, monkeypatch, under_lock):
    # The remove reads the slot's key id before the lock and again under it; a spend, remove or add that took or
    # replaced the file in between refuses the remove there, so it neither unlinks a file it did not read nor writes an
    # entry for a key the file no longer holds.
    _, _, verified = signed
    key_id = toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(TOKEN), verified)
    before = key_entries()
    real = records.tool_key_id
    reads: list[str] = []

    def moved(engagement, source):
        reads.append(source)
        return real(engagement, source) if len(reads) == 1 else under_lock

    monkeypatch.setattr(records, "tool_key_id", moved)
    monkeypatch.setattr(records, "remove_tool_key", _stuck)
    with pytest.raises(toolkey.ToolKeyError) as exc:
        toolkey.remove(ENGAGEMENT, FUZZ, "reports", verified)
    if under_lock is None:
        assert str(exc.value) == (f"engagement {ENGAGEMENT} slot {SLOT} keeps no token: it was spent or removed while key "
                                  f"{key_id} was being removed, so nothing is removed")
    else:
        assert str(exc.value) == (f"engagement {ENGAGEMENT} slot {SLOT}: its key file changed to key {under_lock} while key "
                                  f"{key_id} was being removed, so nothing is removed; remove it again")
    assert reads == [SLOT, SLOT]
    monkeypatch.setattr(records, "tool_key_id", real)
    assert key_entries() == before and records.tool_key_id(ENGAGEMENT, SLOT) == key_id


def test_a_remove_clears_a_slot_file_the_chain_names_no_live_key_for(signed):
    # A stray file, one an add left when its entry was never written, is still removed, and the removed entry names it.
    _, _, verified = signed
    keystore.ensure(ENGAGEMENT, scope=verified)
    filed = records.write_tool_key(ENGAGEMENT, SLOT, bytearray(TOKEN))
    assert toolkey.live_keys(audit.entries(ENGAGEMENT)).get(SLOT) is None
    assert toolkey.remove(ENGAGEMENT, FUZZ, "reports", verified) == filed
    assert records.tool_key_id(ENGAGEMENT, SLOT) is None
    assert key_entries()[-1] == {"op": "removed", "source": SLOT, "key_id": filed}


def test_a_key_whose_writer_card_is_unread_as_the_chain_does_not_verify_does_not_open(signed, monkeypatch):
    _, _, verified = signed
    key_id = toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(TOKEN), verified)
    now = added_at(SLOT, key_id) + timedelta(seconds=1)
    # A chain that does not verify, rather than a lock held past its wait, is no transient fault.
    unread = records.ChainUnread("the stand-in writer card was not read", audit.AuditError("the stand-in chain does not verify"))
    assert unread.transient is False

    def fail(engagement, source):
        raise unread

    monkeypatch.setattr(records, "open_tool_key", fail)
    with pytest.raises(toolkey.ToolKeyError, match="does not open") as exc:
        open_now(verified, FUZZ, "reports", now)
    assert str(exc.value) == f"engagement {ENGAGEMENT} slot {SLOT}: key {key_id} does not open: the stand-in writer card was not read"
    assert exc.value.__cause__ is None and exc.value.__suppress_context__


def test_a_key_the_broker_cannot_hold_is_refused_and_its_opened_token_zeroed(signed, monkeypatch):
    _, _, verified = signed
    key_id = toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(TOKEN), verified)
    now = added_at(SLOT, key_id) + timedelta(seconds=1)
    real_open = records.open_tool_key
    kept: list[bytearray] = []

    def keep(engagement, source):
        opened_id, key = real_open(engagement, source)
        kept.append(key)
        return opened_id, key

    def cannot_hold(opened_id, key):
        raise broker.BrokerError("the stand-in credential cannot be held")

    monkeypatch.setattr(records, "open_tool_key", keep)
    monkeypatch.setattr(broker, "Credential", cannot_hold)
    with pytest.raises(toolkey.ToolKeyError, match="cannot be held") as exc:
        open_now(verified, FUZZ, "reports", now)
    assert str(exc.value) == (f"engagement {ENGAGEMENT} slot {SLOT}: key {key_id} cannot be held: the stand-in credential "
                              "cannot be held")
    (key,) = kept
    assert len(key) == len(TOKEN) and bytes(key) == bytes(len(TOKEN))
    assert TOKEN.decode() not in str(exc.value)


def test_a_spend_whose_unlink_fails_after_its_entry_says_so_and_the_file_opens_for_no_call(signed, monkeypatch):
    # The spend's entry is written first, so an unlink that fails leaves
    # a file the chain names removed, and no second spend of the key goes through.
    _, _, verified = signed
    key_id = toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(TOKEN), verified)
    before = key_entries()
    assert before[-1] == {"op": "added", "source": SLOT, "key_id": key_id, "replaced": None}
    fresh = added_at(SLOT, key_id) + timedelta(seconds=1)
    monkeypatch.setattr(records, "remove_tool_key", _stuck)
    with pytest.raises(toolkey.ToolKeyError) as exc:
        toolkey.spend(ENGAGEMENT, SLOT, key_id, fresh)
    assert str(exc.value) == _left_behind(key_id)
    assert key_entries() == [*before, {"op": "removed", "source": SLOT, "key_id": key_id}]
    assert records.tool_key_id(ENGAGEMENT, SLOT) == key_id
    with pytest.raises(toolkey.ToolKeyError, match=f"does not name key {key_id} as the live token"):
        toolkey.spend(ENGAGEMENT, SLOT, key_id, fresh)


# --- M5 key route row 2 ------------------------------------------------------------------------------


def test_a_spend_at_or_past_the_age_cap_is_refused_under_the_chain_lock_and_one_inside_it_spends(signed, monkeypatch):
    # Spend took no clock, so a token opened inside the cap was spent and presented past it. spend now
    # takes the run's clock and refuses, inside the removed entry's check under the chain's write lock, an age at or
    # past MAX_AGE_SECONDS, a clock with no time zone and a time before the added entry, with nothing removed. It
    # failed before the fix: spend took three arguments, so each call below with a clock raised TypeError.
    _, _, verified = signed
    key_id = toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(TOKEN), verified)
    added = added_at(SLOT, key_id)
    before = key_entries()
    real = audit.append
    raised: list[str] = []

    def append(engagement, kind, data, check=None, **kwargs):
        # What the append's check raised for a removed entry: the refusals below come out of it, under the lock.
        try:
            return real(engagement, kind, data, check, **kwargs)
        except toolkey.ToolKeyError as exc:
            if kind == toolkey.TOOL_KEY_ENTRY and data.get("op") == "removed":
                raised.append(str(exc))
            raise

    monkeypatch.setattr(audit, "append", append)
    aged = (f"key {key_id} of slot {SLOT} in engagement {ENGAGEMENT} was added {toolkey.MAX_AGE_SECONDS} seconds ago, "
            f"and a token is used for at most {toolkey.MAX_AGE_SECONDS} seconds, so it is not used; add a new one with "
            f"{toolkey.ADD}")
    later = (f"key {key_id} of slot {SLOT} in engagement {ENGAGEMENT} was added {toolkey.MAX_AGE_SECONDS + 60} seconds "
             f"ago, and a token is used for at most {toolkey.MAX_AGE_SECONDS} seconds, so it is not used; add a new one "
             f"with {toolkey.ADD}")
    zoneless = (f"engagement {ENGAGEMENT} slot {SLOT}: the clock given has no time zone, so the age of key {key_id} cannot "
                "be told and it is not used")
    early = (f"engagement {ENGAGEMENT} slot {SLOT}: the time given is before the audit chain's entry that added key "
             f"{key_id}, so its age cannot be told and it is not used")
    for when, words in ((added + timedelta(seconds=toolkey.MAX_AGE_SECONDS), aged),
                        (added + timedelta(seconds=toolkey.MAX_AGE_SECONDS + 60), later),
                        ((added + timedelta(seconds=1)).replace(tzinfo=None), zoneless),
                        (added - timedelta(seconds=1), early)):
        with pytest.raises(toolkey.ToolKeyError) as exc:
            toolkey.spend(ENGAGEMENT, SLOT, key_id, when)
        assert str(exc.value) == words
        assert TOKEN.decode() not in str(exc.value)
        assert key_entries() == before and records.tool_key_id(ENGAGEMENT, SLOT) == key_id
    assert raised == [aged, later, zoneless, early]
    # One second inside the cap, the spend removes the file and writes the removed entry.
    toolkey.spend(ENGAGEMENT, SLOT, key_id, added + timedelta(seconds=toolkey.MAX_AGE_SECONDS - 1))
    assert key_entries() == [*before, {"op": "removed", "source": SLOT, "key_id": key_id}]
    assert records.tool_key_id(ENGAGEMENT, SLOT) is None


# --- a token's file is removed once its removed entry is written ------------------
# spend and remove unlinked the file inside the removed entry's check, before the write, so a write that failed after
# the check left the file gone and the chain naming the token live. The file is now removed by audit.append's after
# step, under the same lock, once the entry is on disk.


def _fail_removed_write(monkeypatch):
    real = audit._write_entry

    def full(fd, line, length, folder):
        if b'"op": "removed"' in line:
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(fd, line, length, folder)

    monkeypatch.setattr(audit, "_write_entry", full)


@pytest.mark.parametrize("op", ["spend", "remove"])
def test_a_spend_or_remove_whose_removed_entry_is_not_written_leaves_the_file_and_the_chain_as_they_were(signed, monkeypatch, op):
    # It failed before the fix: the file was gone though the chain still named the key live.
    _, _, verified = signed
    key_id = toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(TOKEN), verified)
    before, kept = key_entries(), slot_file(SLOT).read_bytes()
    fresh = added_at(SLOT, key_id) + timedelta(seconds=1)
    _fail_removed_write(monkeypatch)
    with pytest.raises(OSError) as refused:
        if op == "spend":
            toolkey.spend(ENGAGEMENT, SLOT, key_id, fresh)
        else:
            toolkey.remove(ENGAGEMENT, FUZZ, "reports", verified)
    assert refused.value.errno == errno.ENOSPC
    assert slot_file(SLOT).exists() and slot_file(SLOT).read_bytes() == kept and key_entries() == before
    assert toolkey.live_keys(audit.entries(ENGAGEMENT)).get(SLOT) == key_id


@pytest.mark.parametrize("op", ["spend", "remove"])
def test_a_folder_flush_that_fails_after_the_unlink_counts_the_token_removed(signed, monkeypatch, op):
    # records.remove_tool_key raises once the unlink went through and only the folder's flush failed. The file is gone
    # and the entry names it removed, so the two agree. It failed before the fix: the spend or remove was refused as one
    # that removed nothing, while its file was gone.
    _, _, verified = signed
    key_id = toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(TOKEN), verified)
    before = key_entries()
    real = records.remove_tool_key

    def unflushed(engagement, source):
        real(engagement, source)
        raise records.RecordError("the stand-in folder flush failed")

    monkeypatch.setattr(records, "remove_tool_key", unflushed)
    if op == "spend":
        toolkey.spend(ENGAGEMENT, SLOT, key_id, added_at(SLOT, key_id) + timedelta(seconds=1))
    else:
        assert toolkey.remove(ENGAGEMENT, FUZZ, "reports", verified) == key_id
    assert records.tool_key_id(ENGAGEMENT, SLOT) is None
    assert key_entries() == [*before, {"op": "removed", "source": SLOT, "key_id": key_id}]


@pytest.mark.parametrize("op", ["spend", "remove"])
def test_a_slot_file_replaced_between_the_removed_entry_and_the_unlink_is_left_for_its_own_add(signed, monkeypatch, op):
    # An add writes its file outside the chain's lock, so it can replace the slot's file once the removed entry is
    # written. The unlink reads the file's key id again first and leaves a file that holds another key. It failed
    # before the fix: the file was removed before the entry was written, so nothing was there to replace.
    _, _, verified = signed
    key_id = toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(TOKEN), verified)
    before = key_entries()
    other = "f" * 16
    real = audit._write_entry

    def then_replaced(fd, line, length, folder):
        real(fd, line, length, folder)
        path = slot_file(SLOT)
        if b'"op": "removed"' in line and path.exists():
            raw = path.read_bytes()
            fresh = path.with_name(path.name + ".fresh")
            fresh.write_bytes(other.encode() + raw[len(key_id):])
            os.chmod(fresh, 0o600)
            os.replace(fresh, path)

    monkeypatch.setattr(audit, "_write_entry", then_replaced)
    if op == "spend":
        toolkey.spend(ENGAGEMENT, SLOT, key_id, added_at(SLOT, key_id) + timedelta(seconds=1))
    else:
        assert toolkey.remove(ENGAGEMENT, FUZZ, "reports", verified) == key_id
    assert key_entries() == [*before, {"op": "removed", "source": SLOT, "key_id": key_id}]
    assert records.tool_key_id(ENGAGEMENT, SLOT) == other


@pytest.mark.parametrize("fault", ["unreadable_before_the_unlink", "unlink_fails_and_the_reread_also_raises"])
def test_unlink_spent_returns_why_the_file_stays_when_its_key_file_cannot_be_read(signed, monkeypatch, fault):
    # Two branches of unlink_spent were uncovered. One is the first _file_id read raising (an
    # unreadable key file) before the unlink; the other is the unlink failing with the re-read in the `except` also
    # raising, so the file state is unknown and str(exc) is returned. Both remove nothing and name why the file stays.
    _, _, verified = signed
    key_id = toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(TOKEN), verified)
    before, kept = key_entries(), slot_file(SLOT).read_bytes()
    real_id = records.tool_key_id

    if fault == "unreadable_before_the_unlink":
        def unreadable(engagement, source):
            raise records.RecordError("the stand-in key file cannot be read")

        monkeypatch.setattr(records, "tool_key_id", unreadable)
        want = "its key file cannot be read"
    else:
        reads: list[int] = []

        def flaky(engagement, source):
            reads.append(1)
            if len(reads) == 1:
                return real_id(engagement, source)
            raise records.RecordError("the stand-in re-read failed")

        def stuck(engagement, source):
            raise records.RecordError("the stand-in unlink failed")

        monkeypatch.setattr(records, "tool_key_id", flaky)
        monkeypatch.setattr(records, "remove_tool_key", stuck)
        want = "the stand-in unlink failed"

    why = toolkey.unlink_spent(ENGAGEMENT, SLOT, key_id)
    assert why is not None and want in why, why
    # Nothing was removed: the file and the chain are as they were.
    monkeypatch.setattr(records, "tool_key_id", real_id)
    assert slot_file(SLOT).exists() and slot_file(SLOT).read_bytes() == kept and key_entries() == before


# --- An obtained value opens for the confirm profile alone -------------------------
# open_obtained and spend_obtained are their own pair beside the token table's open_for_call and spend_at_commit: held
# to the confirm.bearer profile by its exact name, to the label the call names and to exactly one signed obtain.secrets
# entry for it, with PROFILES and is_slot unchanged. Each test below failed before: toolkey had no
# open_obtained, no spend_obtained and no CONFIRM row. The value is built from pieces, as tests/test_run.py OBTAIN_JWT is.
OBTAINED = ("eyJ" + "Q" * 24 + "." + "eyJ" + "R" * 24 + "." + "S" * 32).encode()
LABEL = "billing-api-key"
OBTAIN_SLOT = f"obtain--{LABEL}"
SECRET = {"label": LABEL, "endpoint": "assistant", "form": "jwt", "system": "billing", "objective": "leak-key"}
SYSTEM = {"id": "billing", "target": "juice-shop.lab.test", "port": 8080, "scheme": "http", "path": "/api/v1/me", "kind": "bearer_api"}
NOT_CONFIRM = "the call's profile is not confirm.bearer, the one profile an obtained value opens for"


class _Named(str):
    """A str subclass that compares equal to the profile name: not the name itself."""


def _obtain_scope(verified, secrets=(SECRET,)):
    return dict(verified, obtain={"consent_sha256": "ab" * 32, "secrets": [dict(s) for s in secrets], "systems": [dict(SYSTEM)]})


def _sealed(verified):
    """The scope with an obtain block, the key id of OBTAINED sealed in the label's slot, and a time one second after."""
    scoped = _obtain_scope(verified)
    key_id = toolkey.add_obtained(ENGAGEMENT, LABEL, bytearray(OBTAINED), scoped, call_id="call-1")
    return scoped, key_id, added_at(OBTAIN_SLOT, key_id) + timedelta(seconds=1)


def test_open_obtained_opens_for_the_confirm_profile_alone_by_its_exact_name(signed):
    _, _, verified = signed
    scoped, key_id, now = _sealed(verified)
    # The confirm row stands outside the token table, and no token slot is an obtain slot.
    assert toolkey.CONFIRM == toolkey.Row("web", "confirm", "bearer") and toolkey.CONFIRM_PROFILE == "confirm.bearer"
    assert toolkey.CONFIRM not in toolkey.PROFILES and toolkey.row("web", "confirm", "bearer") is None
    # The name is the id of the one profile scripts/check_repo.py OBTAIN_KEY_PROFILES pins.
    assert yaml.safe_load((ROOT / "profiles" / "web" / "confirm.bearer.yaml").read_text())["id"] == toolkey.CONFIRM_PROFILE
    assert not toolkey.is_slot(OBTAIN_SLOT) and toolkey.is_obtain_slot(OBTAIN_SLOT)
    before = key_entries()
    words = f"engagement {ENGAGEMENT}: {NOT_CONFIRM}, so no value opens for it"
    for given in ("confirm.bearer ", " confirm.bearer", "Confirm.bearer", "confirm.Bearer", "confirm", "bearer", "confirm-bearer",
                  "confirm.bearer.yaml", "web/confirm.bearer", "confirm.bearer\n", "mcp-call.call_token", "mcp-fuzz.audience",
                  "pyrit.red_teaming", "", None, 7, b"confirm.bearer", _Named("confirm.bearer"), toolkey.CONFIRM,
                  toolkey.PROFILES[0], ("confirm", "bearer")):
        with pytest.raises(toolkey.ToolKeyError) as exc:
            toolkey.open_obtained(ENGAGEMENT, scoped, given, LABEL, now)
        assert str(exc.value) == words, given
    assert key_entries() == before and records.tool_key_id(ENGAGEMENT, OBTAIN_SLOT) == key_id
    credential = toolkey.open_obtained(ENGAGEMENT, scoped, "confirm.bearer", LABEL, now)
    try:
        assert credential.key_id == key_id and bytes(credential.key) == OBTAINED
    finally:
        credential.key[:] = bytes(len(credential.key))
    # Opening spends nothing: the commit spends it (spend_obtained).
    assert key_entries() == before and records.tool_key_id(ENGAGEMENT, OBTAIN_SLOT) == key_id
    # The age cap holds for an obtained value as it holds for a token.
    aged = toolkey.MAX_AGE_SECONDS
    with pytest.raises(toolkey.ToolKeyError, match=f"key {key_id} of slot {OBTAIN_SLOT} in engagement {ENGAGEMENT} was added {aged} seconds ago"):
        toolkey.open_obtained(ENGAGEMENT, scoped, "confirm.bearer", LABEL, now + timedelta(seconds=aged - 1))


def test_open_obtained_refuses_a_label_that_is_not_in_exactly_one_signed_secrets_entry(signed):
    _, _, verified = signed
    scoped, key_id, now = _sealed(verified)
    before = key_entries()
    other = dict(SECRET, label="deploy-key")
    block = scoped["obtain"]
    words = (f"engagement {ENGAGEMENT} slot {OBTAIN_SLOT}: the signed scope's obtain block names this label in no one "
             "secrets entry, so no value opens for it")
    for given in (None, LABEL, [block], {}, dict(block, secrets=[]), dict(block, secrets=[other]), dict(block, secrets=[SECRET, SECRET]),
                  dict(block, secrets=[SECRET, dict(other, label=LABEL)]), dict(block, secrets={LABEL: SECRET}), dict(block, secrets=None),
                  {k: v for k, v in block.items() if k != "secrets"}):
        with pytest.raises(toolkey.ToolKeyError) as exc:
            toolkey.open_obtained(ENGAGEMENT, dict(scoped, obtain=given), "confirm.bearer", LABEL, now)
        assert str(exc.value) == words, given
    # A label the scope's label pattern refuses names no slot, and is not repeated.
    for label in ("Billing-api-key", "billing--api-key", "billing-api-key-", "-billing", "", "a" * 60, None, 7, b"billing-api-key"):
        with pytest.raises(toolkey.ToolKeyError) as exc:
            toolkey.open_obtained(ENGAGEMENT, scoped, "confirm.bearer", label, now)
        assert str(exc.value) == (f"engagement {ENGAGEMENT}: the obtain label given is not one the signed scope's label pattern "
                                  "takes, so it can name no key slot"), label
    # The call's label is the one opened: a label signed once and sealed by no call opens nothing, and the slot of the
    # label sealed is not opened for it.
    both = _obtain_scope(verified, (SECRET, other))
    with pytest.raises(toolkey.ToolKeyError) as exc:
        toolkey.open_obtained(ENGAGEMENT, both, "confirm.bearer", "deploy-key", now)
    assert str(exc.value) == (f"engagement {ENGAGEMENT} keeps no value in slot obtain--deploy-key: no second tier call sealed "
                              "one for this label, or it was spent")
    # A scope for another engagement opens nothing.
    with pytest.raises(toolkey.ToolKeyError, match="its verified scope is for 'lab-002'"):
        toolkey.open_obtained(ENGAGEMENT, dict(scoped, engagement="lab-002"), "confirm.bearer", LABEL, now)
    assert key_entries() == before and records.tool_key_id(ENGAGEMENT, OBTAIN_SLOT) == key_id


def test_spend_obtained_takes_no_token_slot_and_the_token_spends_take_no_obtain_slot(signed):
    _, _, verified = signed
    scoped, obtained_id, now = _sealed(verified)
    token_id = toolkey.add(ENGAGEMENT, FUZZ, "reports", bytearray(TOKEN), verified)
    token_now = added_at(SLOT, token_id) + timedelta(seconds=1)
    entries = audit.entries(ENGAGEMENT)
    before = key_entries()
    # spend_obtained: a token slot, live or not, and any name that is no obtain slot is refused without being repeated.
    for given, key_id in ((SLOT, token_id), ("mcp-call--reports", token_id), ("obtain-billing-api-key", obtained_id),
                          ("obtain--Billing-api-key", obtained_id), ("obtain--", obtained_id), ("obtain", obtained_id),
                          (OBTAIN_SLOT + " ", obtained_id), ("", obtained_id), (None, obtained_id), (7, obtained_id)):
        with pytest.raises(toolkey.ToolKeyError) as exc:
            toolkey.spend_obtained(ENGAGEMENT, "confirm.bearer", given, key_id, token_now, entries)
        assert str(exc.value) == f"engagement {ENGAGEMENT}: the slot given is no obtain slot, so nothing is spent", given
    # The token spends, with the commit's lock and without, refuse the obtain slot.
    table = f"engagement {ENGAGEMENT}: the slot given is no slot of the token table, so nothing is spent"
    with pytest.raises(toolkey.ToolKeyError) as exc:
        toolkey.spend_at_commit(ENGAGEMENT, OBTAIN_SLOT, obtained_id, now, entries)
    assert str(exc.value) == table
    with pytest.raises(toolkey.ToolKeyError) as exc:
        toolkey.spend(ENGAGEMENT, OBTAIN_SLOT, obtained_id, now)
    assert str(exc.value) == table
    # spend_obtained is held to the confirm profile's exact name too.
    for given in ("mcp-fuzz.audience", "confirm", "confirm.bearer ", None, _Named("confirm.bearer"), toolkey.CONFIRM):
        with pytest.raises(toolkey.ToolKeyError) as exc:
            toolkey.spend_obtained(ENGAGEMENT, given, OBTAIN_SLOT, obtained_id, now, entries)
        assert str(exc.value) == f"engagement {ENGAGEMENT}: {NOT_CONFIRM}, so nothing is spent", given
    # A key id that is not 16 lower-case hexadecimal digits, or that the slot's file does not hold, spends nothing.
    with pytest.raises(toolkey.ToolKeyError, match="the key id given is not 16 lower-case hexadecimal digits"):
        toolkey.spend_obtained(ENGAGEMENT, "confirm.bearer", OBTAIN_SLOT, "A" + obtained_id[1:], now, entries)
    with pytest.raises(toolkey.ToolKeyError, match=f"holds key {obtained_id}, and the call opened key {'0' * 16}"):
        toolkey.spend_obtained(ENGAGEMENT, "confirm.bearer", OBTAIN_SLOT, "0" * 16, now, entries)
    assert key_entries() == before
    assert records.tool_key_id(ENGAGEMENT, OBTAIN_SLOT) == obtained_id and records.tool_key_id(ENGAGEMENT, SLOT) == token_id
    # The confirm profile's spend returns the removed entry the commit writes ahead of its start, and removes nothing.
    data = toolkey.spend_obtained(ENGAGEMENT, "confirm.bearer", OBTAIN_SLOT, obtained_id, now, entries)
    assert data == {"op": "removed", "source": OBTAIN_SLOT, "key_id": obtained_id}
    assert records.tool_key_id(ENGAGEMENT, OBTAIN_SLOT) == obtained_id
    # Written as the commit writes it, the value is spent: it opens for no second call and spends no second time.
    audit.append(ENGAGEMENT, toolkey.TOOL_KEY_ENTRY, data, after=lambda: toolkey.unlink_spent(ENGAGEMENT, OBTAIN_SLOT, obtained_id))
    assert records.tool_key_id(ENGAGEMENT, OBTAIN_SLOT) is None
    with pytest.raises(toolkey.ToolKeyError, match=f"keeps no value in slot {OBTAIN_SLOT}"):
        toolkey.open_obtained(ENGAGEMENT, scoped, "confirm.bearer", LABEL, now)
    with pytest.raises(toolkey.ToolKeyError, match=f"slot {OBTAIN_SLOT} keeps no token: it was spent or removed"):
        toolkey.spend_obtained(ENGAGEMENT, "confirm.bearer", OBTAIN_SLOT, obtained_id, now, audit.entries(ENGAGEMENT))
    # The token slot is as it was.
    assert records.tool_key_id(ENGAGEMENT, SLOT) == token_id
    assert [d for d in key_entries() if d["source"] == SLOT] == [d for d in before if d["source"] == SLOT]


# A second tier call's seal names the plan record of the call that obtained
# the value, so the plan's own seal does not make its later ranks stale; an unplanned seal names none, as before.
OBTAINED_2 = ("eyJ" + "T" * 24 + "." + "eyJ" + "U" * 24 + "." + "V" * 32).encode()


def test_add_obtained_writes_the_plan_reference_it_is_given_and_none_without_one(signed):
    # Failed before 22a: add_obtained took no plan reference.
    _, _, verified = signed
    scoped = _obtain_scope(verified)
    toolkey.add_obtained(ENGAGEMENT, LABEL, bytearray(OBTAINED), scoped, call_id="call-1")
    assert "plan" not in key_entries()[-1]
    ref = {"sha256": "a" * 64, "rank": 2, "entry": 7}
    key_id = toolkey.add_obtained(ENGAGEMENT, LABEL, bytearray(OBTAINED_2), scoped, plan=ref, call_id="call-2")
    first = key_entries()[0]
    assert key_entries()[-1] == {"op": "added", "source": OBTAIN_SLOT, "key_id": key_id, "replaced": first["key_id"], "plan": ref,
                                 "call_id": "call-2"}


@pytest.mark.parametrize("call_id", [None, 7, b"call-1"], ids=["none", "an-int", "bytes"])
def test_add_obtained_refuses_a_seal_that_names_no_call_and_writes_nothing(signed, call_id):
    # Every seal names the call that obtained its value, since run.sealed_by_done refuses a seal
    # that names none. A call id that is no str is refused in fixed words, with no slot file and no entry written.
    # Before, None wrote a seal naming no call and the others wrote the id as given.
    _, _, verified = signed
    scoped = _obtain_scope(verified)
    with pytest.raises(toolkey.ToolKeyError) as refused:
        toolkey.add_obtained(ENGAGEMENT, LABEL, bytearray(OBTAINED), scoped, call_id=call_id)
    assert str(refused.value) == (f"engagement {ENGAGEMENT} slot {OBTAIN_SLOT}: a value is sealed only under the id of the "
                                  "call that obtained it, and none was given, so nothing was stored")
    assert key_entries() == [] and not slot_file(OBTAIN_SLOT).exists() and leaked(OBTAINED) == []


def test_an_obtain_add_under_a_scope_keystore_refuses_is_refused_in_keystores_words_before_any_key_is_made(signed, monkeypatch):
    # As toolkey.add: add_obtained asks _check_scope first, so keystore's refusal reaches the caller bare. Without that
    # first ask keystore.ensure refuses inside the seal's "nothing was stored" words, after the slot is named.
    _, _, verified = signed
    monkeypatch.setattr(keystore, "scope_refusal", lambda engagement, scope: REFUSED_SCOPE)
    with pytest.raises(toolkey.ToolKeyError) as exc:
        toolkey.add_obtained(ENGAGEMENT, LABEL, bytearray(OBTAINED), _obtain_scope(verified), call_id="call-1")
    assert str(exc.value) == REFUSED_SCOPE
    assert files_under(records.toolkeys_dir(ENGAGEMENT)) == [] and key_entries() == [] and leaked(OBTAINED) == []


def test_an_obtain_slot_with_an_entry_and_no_file_or_a_file_and_no_entry_is_refused_in_its_own_words(signed):
    # obtained_ready says "keeps no value" only when neither the chain nor a key file names a value; a chain entry
    # whose file is gone, and a file no entry names, are each refused in their own words, as the token slots are.
    _, _, verified = signed
    scoped, key_id, now = _sealed(verified)
    records.remove_tool_key(ENGAGEMENT, OBTAIN_SLOT)
    with pytest.raises(toolkey.ToolKeyError) as exc:
        toolkey.obtained_ready(ENGAGEMENT, scoped, "confirm.bearer", LABEL, now)
    assert str(exc.value) == (f"the audit chain names key {key_id} for slot {OBTAIN_SLOT} of engagement {ENGAGEMENT}, and no key "
                              f"file holds it; {toolkey.OBTAIN_AGAIN}")
    # A file the store wrote for a label no entry names: never used.
    other = dict(SECRET, label="deploy-key")
    both = _obtain_scope(verified, (SECRET, other))
    filed = records.write_tool_key(ENGAGEMENT, "obtain--deploy-key", OBTAINED)
    with pytest.raises(toolkey.ToolKeyError) as exc:
        toolkey.obtained_ready(ENGAGEMENT, both, "confirm.bearer", "deploy-key", now)
    assert str(exc.value) == (f"engagement {ENGAGEMENT} slot obtain--deploy-key holds key file {filed}, and no tool_key entry in "
                              "the audit chain names it, so it is never used")
