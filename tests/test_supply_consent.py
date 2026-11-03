"""Consent to install the third-party tools: the screen, the answer and the tools chain.

`knight tools install` shows a screen with one block per tool Knight builds from a folder with a tool lock, in
catalog order: the version and tier, the official source, the license, what the upstream signs and the identity Knight
pins for it, the build folder and each artifact, then the lock hash (the SHA-256 of the canonical map of every lock
entry shown) and the screen's own SHA-256. The answer goes into the tools chain, `<Knight home>/tools/chain.jsonl`,
written with the audit chain's own entry format and hash rules under one reserved id no engagement can take. A
consent covers the lock hash it names and nothing else.

No test here reaches the network: every fetch and build function fails the test if it is called.
"""

import hashlib
import json

import pytest

from knight import audit, decision, images, paths, supply
from test_supply_lock import copy_repo

# The tools the screen lists, in catalog order, with each one's build folder, license and official source.
SHOWN = (("nmap", "nmap", "Nmap Public Source License", "https://nmap.org"),
         ("naabu", "naabu", "MIT", "https://github.com/projectdiscovery/naabu"),
         ("zap", "zap", "Apache-2.0", "https://github.com/zaproxy/zaproxy"),
         ("scrapling", "crawler", "BSD-3-Clause", "https://github.com/D4Vinci/Scrapling"))
ANSWER_KEYS = {"lock_sha256", "screen_sha256", "tools", "how", "pid"}


@pytest.fixture
def no_install(monkeypatch):
    """Every way an install fetches, verifies, builds or writes the machine lock fails the test."""

    def refuse(name):
        def called(*args, **kwargs):
            pytest.fail(f"{name} ran, and nothing may fetch, build or write the machine lock here")
        return called

    for name in ("fetch", "stage", "write_machine_lock", "verify_openpgp", "_download_file", "_download_bytes"):
        monkeypatch.setattr(supply, name, refuse(f"supply.{name}"))
    for name in ("ready", "_build"):
        monkeypatch.setattr(images, name, refuse(f"images.{name}"))


@pytest.fixture
def repo(tmp_path):
    return copy_repo(tmp_path / "repo")


def block(text: str, tool: str) -> str:
    """The screen's block for `tool`: the paragraph whose first line starts with the tool's name and a space."""
    (found,) = [b for b in text.split("\n\n") if b.startswith(f"{tool} ")]
    return found


def never(question: str) -> bool:
    pytest.fail("a person was asked, and nobody may be asked here")


def quiet(text: str) -> None:
    return None


def test_the_screen_lists_source_license_signer_and_folder_for_every_tool(no_install):
    shown = supply.screen()
    text = shown.text
    # One block per tool, in catalog order, and none for OPA, the gate's judge, or for Playwright, which has no
    # build folder yet.
    starts = [text.index(f"\n{tool} ") for tool, *_ in SHOWN]
    assert starts == sorted(starts)
    assert not [b for b in text.split("\n\n") if b.split(" ", 1)[0].lower() in ("opa", "playwright")]
    for tool, folder, license, source in SHOWN:
        entry = supply.read_lock(folder)
        found = block(text, tool)
        assert found.startswith(f"{tool} {entry['version']}, repository tier")
        assert f"Official source: {source}" in found
        assert f"License: {license}" in found
        assert f"Build folder: {folder}/" in found
        assert "Knight builds the image on this machine and never ships the tool" in found
        assert f"Lock entry SHA-256: {supply.lock_sha256(entry)}" in found
    nmap = block(text, "nmap")
    assert "Upstream signs: each release with OpenPGP; Knight checks the signature with gpgv against the key it pins, " \
           "fingerprint 436D66AB9A798425FDA0E3F801AF9F036B9355D0" in nmap
    assert "You install nmap from nmap.org yourself" in nmap
    assert "License note: counsel to confirm whether the NPSL covers Knight's adapter before release" in nmap
    assert "Artifact nmap-7.993.tar.bz2: https://nmap.org/dist/nmap-7.993.tar.bz2, SHA-256 " \
           "270e55f04915bfcecb5db8feb959d4c5ba86a48c094520a4f1c07571e1c79c59, size not recorded in the lock" in nmap
    naabu = block(text, "naabu")
    assert "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8" in naabu
    assert "Artifact module: github.com/projectdiscovery/naabu/v2 v2.7.0, h1:" in naabu
    # The rows that pin no identity say so plainly: the install refuses them and fetches nothing for them.
    for tool in ("zap", "scrapling"):
        found = block(text, tool)
        assert "Upstream signs: nothing Knight checks; Knight checks the hash in the lock" in found
        assert f"Not installed yet: Knight pins no identity for {tool}'s upstream, so this install refuses {tool} " \
               "and fetches nothing for it" in found
        assert "License note" not in found
    assert "Artifact image: ghcr.io/zaproxy/zaproxy:2.17.0@sha256:" in block(text, "zap")
    assert "180463 bytes" in block(text, "scrapling")
    assert "Also not installed by this command: playwright, which has no build folder yet" in text
    # The lock hash is the SHA-256 of the canonical map of every lock entry shown, and the screen hash covers every
    # line above its own.
    entries = {tool: supply.read_lock(folder) for tool, folder, *_ in SHOWN}
    assert shown.lock_sha256 == hashlib.sha256(supply.canonical_lock_bytes(entries)).hexdigest()
    assert f"\nLock hash: {shown.lock_sha256}\n" in text
    body, last = text.rstrip("\n").rsplit("\n", 1)
    assert last == f"Screen SHA-256: {shown.screen_sha256}"
    assert shown.screen_sha256 == hashlib.sha256((body + "\n").encode("utf-8")).hexdigest()
    assert list(shown.tools) == [{"tool": tool, "version": entries[tool]["version"],
                                  "lock_entry_sha256": supply.lock_sha256(entries[tool])} for tool, *_ in SHOWN]


def test_the_screen_refuses_a_lock_that_breaks_its_pins(repo, no_install):
    entry = json.loads((repo / "nmap" / supply.LOCK).read_bytes())
    entry["signer"]["identity"] = "0" * 40
    (repo / "nmap" / supply.LOCK).write_bytes(supply.canonical_lock_bytes(entry))
    with pytest.raises(supply.ConsentError, match="nmap/tool.lock: signer is"):
        supply.screen(repo)


def test_the_tools_chain_verifies_with_audit_rules(no_install):
    shown = supply.screen()
    first = supply.consent(at_terminal=True, confirm=lambda question: False, accept_lock=None, show=quiet)
    second = supply.consent(at_terminal=False, confirm=never, accept_lock=shown.lock_sha256, show=quiet)
    path = supply.tools_chain()
    assert path == paths.home() / "tools" / "chain.jsonl"
    assert path.stat().st_mode & 0o777 == 0o600 and path.parent.stat().st_mode & 0o777 == 0o700
    assert audit.verify(path) == 2
    lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert lines == [first, second] == supply.tools_entries()
    assert [e["kind"] for e in lines] == ["tool_declined", "tool_consent"]
    assert [e["seq"] for e in lines] == [0, 1] and lines[0]["prev"] == audit.GENESIS
    assert lines[1]["prev"] == lines[0]["hash"]
    for e in lines:
        assert e["engagement"] == supply.TOOLS_CHAIN_ID and e["sync"] == "full" and e["hash"] == audit._digest(e)
        assert set(e["data"]) == ANSWER_KEYS
    assert lines[0]["data"]["how"] == "terminal" and lines[1]["data"]["how"] == "flag"
    # No engagement chain was written.
    assert not (paths.home() / "audit").exists()
    # An edited line breaks the chain for audit's verify and for the tools chain's own reader, and takes no entry.
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace('"how": "terminal"', '"how": "flag"', 1), encoding="utf-8")
    with pytest.raises(audit.AuditError, match="entry 0 was changed"):
        audit.verify(path)
    with pytest.raises(audit.AuditError):
        supply.tools_entries()
    with pytest.raises(audit.AuditError):
        supply.consent(at_terminal=False, confirm=never, accept_lock=shown.lock_sha256, show=quiet)
    assert len(path.read_text(encoding="utf-8").splitlines()) == 2


def test_the_tools_chain_refuses_a_symbolic_link_or_a_shared_folder(tmp_path, no_install):
    path = supply.tools_chain()
    paths.private_dir(path.parent)
    target = tmp_path / "elsewhere.jsonl"
    target.write_text("", encoding="utf-8")
    path.symlink_to(target)
    with pytest.raises(audit.AuditError, match="symbolic link"):
        supply.consent(at_terminal=True, confirm=lambda question: False, accept_lock=None, show=quiet)
    assert target.read_text(encoding="utf-8") == ""
    path.unlink()
    path.parent.chmod(0o770)
    with pytest.raises(audit.AuditError, match="writable by other users"):
        supply.consent(at_terminal=True, confirm=lambda question: False, accept_lock=None, show=quiet)
    assert not path.exists()


def test_the_tools_chain_id_is_refused_as_an_engagement_id():
    reserved = supply.TOOLS_CHAIN_ID
    assert not paths.safe_id(reserved)
    with pytest.raises(audit.AuditError, match="cannot name a file"):
        audit.chain_path(reserved)
    with pytest.raises(audit.AuditError, match="cannot name a file"):
        audit.append(reserved, "call", {})
    # No engagement id names the tools chain's file: every engagement chain sits in the audit folder.
    assert supply.tools_chain().parent != audit.chain_path("lab-001").parent
    assert not (paths.home() / "audit").exists()


def test_a_consent_for_one_lock_does_not_install_another(repo, no_install):
    before = supply.screen(repo)
    entry = supply.consent(at_terminal=False, confirm=never, accept_lock=before.lock_sha256, show=quiet, root=repo)
    assert entry["kind"] == "tool_consent" and entry["data"]["lock_sha256"] == before.lock_sha256
    assert supply.consented(entry, repo) == entry
    # The nmap lock moves between the screen and the install: the consent covers the old lock hash only.
    lock = json.loads((repo / "nmap" / supply.LOCK).read_bytes())
    lock["artifacts"][0]["size"] = 13_000_000
    (repo / "nmap" / supply.LOCK).write_bytes(supply.canonical_lock_bytes(lock))
    after = supply.screen(repo)
    assert after.lock_sha256 != before.lock_sha256
    with pytest.raises(supply.ConsentError) as refused:
        supply.consented(entry, repo)
    assert before.lock_sha256 in str(refused.value) and after.lock_sha256 in str(refused.value)
    with pytest.raises(supply.ConsentError, match="--accept-lock"):
        supply.consent(at_terminal=False, confirm=never, accept_lock=before.lock_sha256, show=quiet, root=repo)
    # A consent that is not the newest answer, or an entry that is not in the tools chain, covers nothing.
    newer = supply.consent(at_terminal=True, confirm=lambda question: False, accept_lock=None, show=quiet, root=repo)
    assert newer["kind"] == "tool_declined"
    with pytest.raises(supply.ConsentError, match="newest answer"):
        supply.consented(newer, repo)
    forged = dict(entry, data=dict(entry["data"], lock_sha256=after.lock_sha256))
    with pytest.raises(supply.ConsentError, match="not an entry of the tools chain"):
        supply.consented(forged, repo)
    assert not supply.machine_lock_path().exists()


def test_the_answers_change_no_fact_an_engagement_plan_rests_on():
    for kind in ("tool_consent", "tool_declined", "tool_installed", "tool_install_failed"):
        assert kind in decision.NO_FACT


def test_in_use_names_each_engagement_with_open_work_or_a_live_run_credential():
    from datetime import UTC, datetime, timedelta

    daemon = {"name": "lanes", "host": "unix:///tmp/test.sock", "id": "test-daemon"}
    audit.append("eng-open", "call_started", {"run_id": "r1", "daemon": daemon})
    later = (datetime.now(UTC) + timedelta(minutes=10)).isoformat()
    audit.append("eng-cred", "credential_issue", {"run_id": "r2", "token_id": "abcd1234", "replaces": None,
                                                  "expires": later})
    # A credential that expired, one that was revoked, and a call that closed its start leave nothing in use.
    earlier = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    audit.append("eng-old", "credential_issue", {"run_id": "r3", "token_id": "efgh5678", "replaces": None,
                                                 "expires": earlier})
    audit.append("eng-revoked", "credential_issue", {"run_id": "r4", "token_id": "ijkl9012", "replaces": None,
                                                     "expires": later})
    audit.append("eng-revoked", "credential_revoke", {"run_id": "r4", "token_id": "ijkl9012", "reason": "done"})
    start = audit.append("eng-done", "call_started", {"run_id": "r5", "daemon": daemon})
    audit.append("eng-done", "call", {"run_id": "r5", "start_entry": start["seq"]})
    found = supply.in_use()
    assert len(found) == 2
    assert found[0].startswith("engagement eng-cred has a run credential for run r2 that expires at ")
    assert found[1].startswith("engagement eng-open has open work: entry 0")
    # A chain Knight cannot verify cannot say it is idle, so it counts as in use.
    chain = audit.chain_path("eng-old")
    chain.write_text(chain.read_text(encoding="utf-8").replace("efgh5678", "zzzz5678"), encoding="utf-8")
    assert any(line.startswith("engagement eng-old: its audit chain does not verify") for line in supply.in_use())
