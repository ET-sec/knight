"""Each engagement chain names the tools in force: a `tool_set` entry before its first call, and again after the lock
moves.

The entry is `{"lock_sha256", "tools": {tool: {"version", "lock_entry_sha256", "image_id"}}, "tools_chain": {"seq",
"hash"}}`, written through audit.append by `supply.record_tool_set` before any claim or spend, when the engagement's last
`tool_set` names another lock hash or there is none. The calls run on the fake Docker of tests/test_run.py, whose
fixture installs every third-party tool (fakebackend.installed)."""

import hashlib
import json

import pytest
from opabin import needs_opa

import fakebackend
from knight import audit, decision, failure, paths, run, supply
from test_run import SCAN, TEST_TAG, _calls, _claims, docker, home, verified  # noqa: F401 - fixtures

ENGAGEMENT = SCAN["engagement"]


def tool_sets() -> list[dict]:
    return [e for e in audit.read(ENGAGEMENT) if e["kind"] == supply.TOOL_SET]


def committed() -> dict[str, dict]:
    """Each third-party tool's committed lock, by tool."""
    return {tool: supply.read_lock(folder) for folder, tool in supply.locked_folders().items()}


def lock_hash(entries: dict[str, dict]) -> str:
    return hashlib.sha256(supply.canonical_lock_bytes(entries)).hexdigest()


def ran(verified, run_id: str) -> run.Result:
    result = run.execute(dict(SCAN, run_id=run_id), verified[0], verified[2])
    assert result.status == "done", (result.status, result.reasons)
    return result


def move_nmap_lock() -> dict:
    """A machine lock row for nmap at a newer version, installed: the manifest row holds that entry and its image."""
    row = dict(supply.read_lock("nmap"), tier="latest", released="2099-01-01")
    row["version"] += ".1"
    supply.write_machine_lock({"nmap": row})
    fakebackend.installed("nmap", tag=TEST_TAG)
    rows = {tool: r.as_dict() for tool, r in supply.manifest().items()}
    rows["nmap"].update(version=row["version"], lock_entry_sha256=supply.lock_sha256(row))
    paths.replace_private(supply.manifest_path(), supply.canonical_lock_bytes(rows))
    return row


@needs_opa
def test_an_engagement_records_a_tool_set_before_its_first_call(verified, home, docker):
    ran(verified, "r1")
    chain = audit.entries(ENGAGEMENT)
    kinds = [e["kind"] for e in chain]
    assert kinds.count(supply.TOOL_SET) == 1 and kinds.index(supply.TOOL_SET) < kinds.index(audit.CALL_STARTED), kinds
    (entry,) = tool_sets()
    data = entry["data"]
    assert set(data) == {"lock_sha256", "tools", "tools_chain"}
    locks = committed()
    # The lock hash is the consent screen's: every committed lock, by tool, as canonical JSON.
    assert data["lock_sha256"] == lock_hash(locks) == supply.screen().lock_sha256
    installed = supply.manifest()
    assert data["tools"] == {tool: {"version": e["version"], "lock_entry_sha256": supply.lock_sha256(e), "image_id": installed[tool].image_id}
                             for tool, e in locks.items()}
    assert set(data["tools"]) == {"nmap", "naabu", "zap", "scrapling", "jwt_tool", "garak", "mcp-scan", "pyrit", "nuclei", "subfinder", "s3scanner", "dnsx", "invoke-atomic",
                                  "playwright", "smugglex", "web-cache-vulnerability-scanner", "ffuf", "grpcurl", "proxy", "tshark", "zeek", "stealth", "re-identify", "ghidra", "rea", "kubescape", "graphql-cop", "sqlmap"}
    # No tools chain yet: nothing to point at.
    assert data["tools_chain"] is None
    # The whole line stays under 16 KiB and names no target, address or path of the call.
    line = audit.chain_path(ENGAGEMENT).read_text(encoding="utf-8").splitlines()[entry["seq"]]
    assert len(line.encode("utf-8")) < 16 << 10
    for value in (SCAN["target"], "172.18.0.2", "juice-shop", "lab.test"):
        assert value not in line, value
    # A tool_set changes no fact a plan rests on.
    assert supply.TOOL_SET in decision.NO_FACT
    # A tool whose manifest row was installed from another lock entry than the one in force names no image.
    row = dict(locks["nmap"], tier="latest", released="2099-01-01", version=locks["nmap"]["version"] + ".1")
    supply.write_machine_lock({"nmap": row})
    assert supply.tool_set()["tools"]["nmap"] == {"version": row["version"], "lock_entry_sha256": supply.lock_sha256(row), "image_id": None}


@needs_opa
def test_a_tool_set_is_written_again_after_the_lock_moves_and_not_otherwise(verified, home, docker):
    ran(verified, "r1")
    ran(verified, "r2")
    (first,) = tool_sets()
    # The lock moves: a machine lock row replaces nmap's committed lock, installed. The next call writes a new entry.
    row = move_nmap_lock()
    ran(verified, "r3")
    ran(verified, "r4")
    sets = tool_sets()
    assert len(sets) == 2, [e["seq"] for e in sets]
    moved = sets[1]["data"]
    locks = dict(committed(), nmap=row)
    assert moved["lock_sha256"] == lock_hash(locks) != first["data"]["lock_sha256"]
    assert moved["tools"]["nmap"] == {"version": row["version"], "lock_entry_sha256": supply.lock_sha256(row),
                                      "image_id": supply.manifest()["nmap"].image_id}
    assert {t: v for t, v in moved["tools"].items() if t != "nmap"} == {t: v for t, v in first["data"]["tools"].items() if t != "nmap"}
    starts = [e["seq"] for e in audit.read(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED]
    assert first["seq"] < starts[0] and starts[1] < sets[1]["seq"] < starts[2]
    # Back to the committed lock: the engagement's last entry names another hash, so a third is written, equal in its
    # lock hash to the first.
    supply.write_machine_lock({})
    fakebackend.installed("nmap", tag=TEST_TAG)
    ran(verified, "r5")
    sets = tool_sets()
    assert len(sets) == 3 and sets[2]["data"]["lock_sha256"] == first["data"]["lock_sha256"]
    # Written directly, with nothing moved, it writes nothing.
    assert supply.record_tool_set(ENGAGEMENT) is None and len(tool_sets()) == 3


@needs_opa
def test_tool_set_points_at_the_tools_chain_head(verified, home, docker):
    def declined() -> dict:
        return supply.consent(at_terminal=True, confirm=lambda _: False, accept_lock=None, show=lambda _: None)

    head = declined()
    ran(verified, "r1")
    (entry,) = tool_sets()
    assert entry["data"]["tools_chain"] == {"seq": head["seq"], "hash": head["hash"]}
    assert supply.tools_entries()[-1] == head
    # The tools chain moving alone writes nothing: the lock did not move.
    newer = declined()
    ran(verified, "r2")
    assert len(tool_sets()) == 1
    # Once the lock moves, the new entry names the tools chain's head then.
    move_nmap_lock()
    ran(verified, "r3")
    assert tool_sets()[-1]["data"]["tools_chain"] == {"seq": newer["seq"], "hash": newer["hash"]}


@needs_opa
def test_a_call_whose_tool_set_cannot_be_recorded_refuses_before_any_claim(verified, home, docker, monkeypatch):
    # A tool_set over its cap is never written: the call refuses as Knight's own state, which no run credential
    # counts, before any claim and any container.
    monkeypatch.setattr(supply, "MAX_TOOL_SET", 64)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.failure_class == failure.INFRA_FATAL, (result.status, result.reasons)
    assert "longer than" in result.reasons[0], result.reasons
    assert tool_sets() == [] and _claims() == [] and docker.calls == []
    assert [e["kind"] for e in audit.read(ENGAGEMENT)].count(audit.CALL_STARTED) == 0
    assert json.loads(json.dumps(result.reasons))  # the reason is plain text a record keeps


@needs_opa
@pytest.mark.parametrize("why", ["broken", "others_read", "link"])
def test_a_tools_chain_knight_cannot_trust_refuses_tool_state_untrusted_and_a_run_credential_counts_it(
        verified, home, docker, why):
    # With no install record, the run-time check never reads the tools chain, so a chain
    # that exists and cannot be trusted reached the tool_set as ToolSetError and refused infra_fatal, uncounted, while
    # every other supply state Knight cannot trust refuses tool_state_untrusted as counted policy. A chain whose hashes
    # do not verify, one other users may read, and a link in its place now refuse that way, before any claim.
    from knight import credential

    head = supply.consent(at_terminal=True, confirm=lambda _: False, accept_lock=None, show=lambda _: None)
    cred = credential.RunCredential(ENGAGEMENT, {"r1"}, lambda: verified[0], verified[0])
    chain = supply.tools_chain()
    if why == "broken":
        chain.write_text(chain.read_text(encoding="utf-8").replace(head["hash"], "0" * 64), encoding="utf-8")
    elif why == "others_read":
        chain.chmod(0o644)
    else:
        held = chain.parent / "elsewhere.jsonl"
        paths.replace_private(held, chain.read_bytes())
        chain.unlink()
        chain.symlink_to(held)
    assert not supply.install_record_path().exists()
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.failure_class == failure.POLICY, (result.status, result.reasons)
    (said,) = result.reasons
    assert said.startswith(f"{supply.UNTRUSTED}: ") and "tools chain" in said, said
    entry = _calls()[-1]
    assert entry["failure_class"] == failure.POLICY and failure.counted(entry), entry
    assert cred._refused_since_renewal() == 1
    assert tool_sets() == [] and _claims() == [] and docker.calls == []


def test_a_closed_engagement_takes_no_tool_set(home):
    # The entry is checked under the chain's lock like every other: once the engagement is closed, nothing is added.
    audit.append(ENGAGEMENT, audit.CLOSED, {"by": "tester"})
    with pytest.raises(audit.AuditError, match="was closed"):
        supply.record_tool_set(ENGAGEMENT)
    assert tool_sets() == []


def test_an_engagement_with_a_closed_marker_alone_takes_no_tool_set(home):
    # A5: audit.not_closed refuses on the closed marker as well as on the chain's engagement_closed entry. With the
    # marker alone, and no such entry in the chain, the tool set is refused in the marker's words and the chain is
    # left byte for byte as it was. Failed first with the check taken out of record_tool_set's append.
    audit.append(ENGAGEMENT, "note", {"n": 1})
    held = audit.read_text(ENGAGEMENT)
    marker = audit.closed_path(ENGAGEMENT)
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("")
    with pytest.raises(audit.AuditError) as refused:
        supply.record_tool_set(ENGAGEMENT)
    assert str(refused.value) == (f"engagement {ENGAGEMENT} is closed ({marker}): it takes no call, no claim and no new "
                                  "key, whatever its audit chain holds; reopening it needs a new engagement id")
    assert audit.read_text(ENGAGEMENT) == held and tool_sets() == []


def test_a_tool_set_is_written_again_when_an_installed_image_id_changes_and_not_otherwise(home):
    # A tool_set names each tool's installed image id, so one written before the install, with no
    # ids, is out of date once the tools are installed, and so is one written before a reinstall that followed
    # image_id_moved, though the lock hash is the same in all three. Nothing else moving writes nothing.
    fakebackend.uninstalled()
    first = supply.record_tool_set(ENGAGEMENT)
    assert first is not None and {t["image_id"] for t in first["data"]["tools"].values()} == {None}
    assert supply.record_tool_set(ENGAGEMENT) is None
    fakebackend.installed()
    second = supply.record_tool_set(ENGAGEMENT)
    assert second is not None and second["data"]["lock_sha256"] == first["data"]["lock_sha256"]
    assert None not in {t["image_id"] for t in second["data"]["tools"].values()}
    assert supply.record_tool_set(ENGAGEMENT) is None
    # The daemon gave nmap's tag another id (image_id_moved), and knight tools install built it again.
    rebuilt = "sha256:" + "c" * 64
    fakebackend.installed("nmap", image_id=rebuilt)
    third = supply.record_tool_set(ENGAGEMENT)
    assert third is not None and third["data"]["tools"]["nmap"]["image_id"] == rebuilt
    assert {t: v for t, v in third["data"]["tools"].items() if t != "nmap"} == \
        {t: v for t, v in second["data"]["tools"].items() if t != "nmap"}
    assert supply.record_tool_set(ENGAGEMENT) is None and len(tool_sets()) == 3


def test_the_tool_set_cap_measures_the_chain_line_as_written(home, monkeypatch):
    # The cap is on the line audit.append writes, newline included, at the edge: a cap one byte
    # short of the line refuses it and writes nothing, and a cap of exactly its length writes it.
    fakebackend.installed()
    first = supply.record_tool_set("eng-cap-a")
    assert first is not None
    [line] = audit.chain_path("eng-cap-a").read_bytes().splitlines(keepends=True)
    monkeypatch.setattr(supply, "MAX_TOOL_SET", len(line) - 1)
    with pytest.raises(supply.ToolSetError, match=f"the tool set's chain line is {len(line)} bytes"):
        supply.record_tool_set("eng-cap-b")
    assert audit.read_text("eng-cap-b") in (None, "")
    monkeypatch.setattr(supply, "MAX_TOOL_SET", len(line))
    assert supply.record_tool_set("eng-cap-b") is not None
    assert [len(x) for x in audit.chain_path("eng-cap-b").read_bytes().splitlines(keepends=True)] == [len(line)]
