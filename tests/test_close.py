"""knight engagement close: a halted engagement's evidence shredded for good, its audit chain kept.

Each test halts an engagement with sealed records, as an operator would, and closes it with the operator's key. The
engagement keeps file custody (tests/conftest.py), so its wrapped root is a file close deletes. A second engagement
beside it shows that closing one leaves the other whole.
"""

import contextlib
import json
import os
import secrets
import warnings
from datetime import UTC, datetime
from pathlib import Path

import pytest
import sealed
import yaml

from knight import approval, audit, cli, close, commit, decision, graph, keystore, parse, records, run, scope

ROOT = Path(__file__).resolve().parents[1]
ENGAGEMENT, OTHER = "lab-001", "lab-002"
TARGET = "juice-shop.lab.test"
NMAP = (b'<?xml version="1.0"?><nmaprun start="1"><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>'
        b'<ports><port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/></port></ports></host></nmaprun>')
SCAN = {"lane": "scout", "tool": "nmap", "profile": "service-scan", "target": TARGET, "args_sha256": "0" * 64}


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0)
    from knight import guard

    monkeypatch.setattr(guard, "drop_all", lambda engagement, **_: [])
    return tmp_path / "home"


@pytest.fixture
def keys(tmp_path):
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    return private, public


def signed(tmp_path, keys, engagement=ENGAGEMENT):
    """The lab scope for `engagement`, signed by the operator: its path and its verified contents."""
    doc = yaml.safe_load((ROOT / "examples" / "scope" / "lab.yaml").read_text())
    doc["scope"]["engagement"] = engagement
    path = tmp_path / f"{engagement}.yaml"
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, keys[0])
    return path, scope.verify(path, keys[1])


def scanned(engagement, verified, run_id="r1"):
    """A finished scan of TARGET, sealed under the engagement's key, with its `call` entry; and one sealed loot."""
    sealed.key(engagement, verified)
    result = run.Result("done", {"engagement": engagement, "run_id": run_id, **SCAN, "resolved_address": "192.0.2.10"})
    result.evidence_sha256 = run.store_evidence(engagement, NMAP)
    result.assets = [{"target": TARGET, **a} for a in parse.parse("nmap_xml_v1", NMAP)]
    records.write_loot(engagement, "L-0123456789ab", b'{"secret": "hunter2"}')
    return run.write_record(result, {})


def halted(engagement):
    audit.halt(engagement, "the test is over", "operator")
    assert audit.halted(engagement)


def closed(engagement, keys, verified):
    return close.close(engagement, verified["operator"], keys[0], keys[1], verified_scope=verified)


def files_under(folder: Path) -> list[Path]:
    return sorted(p for p in folder.rglob("*") if p.is_file()) if folder.exists() else []


def kinds(engagement):
    return [entry["kind"] for entry in audit.read(engagement)]


@pytest.fixture
def two(home, tmp_path, keys, idle_daemons):
    """lab-001 and lab-002, each with a sealed scan; lab-001 halted. Their verified scopes, by engagement."""
    scopes = {}
    for engagement in (ENGAGEMENT, OTHER):
        scopes[engagement] = signed(tmp_path, keys, engagement)[1]
        scanned(engagement, scopes[engagement])
    halted(ENGAGEMENT)
    records.forget()
    return scopes


# Each test below failed before its fix: Knight had no close.


def test_after_close_reads_fail_closed_and_other_engagements_verify(two, keys):
    assert graph.build(ENGAGEMENT)["nodes"]
    records.forget()
    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    records.forget()
    with pytest.raises(Exception, match=f"engagement {ENGAGEMENT} was closed at audit chain entry"):
        graph.build(ENGAGEMENT)
    with pytest.raises(records.RecordError, match="closed"):
        list(records.open(ENGAGEMENT).vouched_records()[1])
    # Both chains still verify, and the other engagement reads as before.
    assert audit.verify(audit.chain_path(ENGAGEMENT)) == len(kinds(ENGAGEMENT))
    assert audit.verify(audit.chain_path(OTHER)) == len(kinds(OTHER))
    assert [n["id"] for n in graph.build(OTHER)["nodes"] if n["kind"] == "service"] == [f"service:{TARGET}@192.0.2.10:80/tcp"]


def test_after_close_a_claim_and_a_standing_approved_call_are_refused(two, keys):
    #  An approval signed before the close is still in its time. It binds exec_sha256,
    # as every approval does since approval/2 (decision 0021).
    call = {"engagement": ENGAGEMENT, "run_id": "r2", **SCAN, "exec_sha256": "e" * 64}
    signed_call = approval.sign(dict(call), two[ENGAGEMENT]["operator"], keys[0])
    entry = closed(ENGAGEMENT, keys, two[ENGAGEMENT]).entry
    assert audit.halted(ENGAGEMENT) and audit.apply_halt(two[ENGAGEMENT])["halted"] is True
    result = run.execute(dict(call), two[ENGAGEMENT], keys[1], approval_doc=signed_call)
    assert result.status == "refused" and "closed" in result.reasons[0] and result.failure_class == "infra_fatal"
    # The commit refuses on the chain's entry alone, whatever the caller says of the halt file.
    entries = audit.entries(ENGAGEMENT)
    ref = {"sha256": "a" * 64, "rank": 1}
    for given in ({"nonce": signed_call["nonce"], "ref": None}, {"nonce": None, "ref": ref}):
        verdict = commit.check(entries, dict(call, approval=signed_call), verified_scope=two[ENGAGEMENT], expect_entry=None,
                               halted=False, **given)
        assert verdict.reason == audit.closed_refusal(ENGAGEMENT, entry)
    with pytest.raises(decision.DecisionError, match="closed"):
        decision.claim(dict(call), ref, two[ENGAGEMENT])
    assert kinds(ENGAGEMENT)[-1] == audit.CLOSED


def test_no_new_wrapped_key_appears_after_close(two, keys, home):
    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    records.forget()
    wrapped = records.keys_dir(ENGAGEMENT) / keystore.WRAPPED
    assert not wrapped.exists()
    with pytest.raises(keystore.KeystoreError, match="closed"):
        keystore.ensure(ENGAGEMENT, scope=two[ENGAGEMENT])
    with pytest.raises(keystore.KeystoreError, match="closed"):
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=two[ENGAGEMENT])
    with pytest.raises(records.RecordError, match="closed"):
        records.store_evidence(ENGAGEMENT, b"new output")
    assert not wrapped.exists() and files_under(records.engagement_dir(ENGAGEMENT)) == []
    assert kinds(ENGAGEMENT).count(keystore.KEY) == 1


def test_close_refuses_under_legal_hold(home, tmp_path, keys, idle_daemons):
    # 07's name. An injection pause sets the hold; close names its entry and changes nothing.
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    hold = audit.append(ENGAGEMENT, "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    halted(ENGAGEMENT)
    before = audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT))
    with pytest.raises(audit.AuditError, match=f"a legal hold stands on engagement {ENGAGEMENT}, set at audit chain entry {hold['seq']} \\(injection_suspected\\)"):
        closed(ENGAGEMENT, keys, verified)
    assert (audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT))) == before


def test_after_shred_the_chain_still_names_every_target(two, keys):
    # 07's name (KN-DATA-05): the chain outlives the shred, so what was tested stays named.
    def targets():
        return {entry["data"].get("target") for entry in audit.entries(ENGAGEMENT) if entry["kind"] == "call"}

    assert targets() == {TARGET}
    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert targets() == {TARGET}
    assert audit.verify(audit.chain_path(ENGAGEMENT)) == len(kinds(ENGAGEMENT))


def test_close_purges_the_evidence_copy(two, keys, tmp_path, capsys):
    # 07's KN-DATA-02 name, through the command line.
    store = records.engagement_dir(ENGAGEMENT)
    assert files_under(store)
    path = tmp_path / f"{ENGAGEMENT}.yaml"
    code = cli.main(["engagement", "close", ENGAGEMENT, "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1])])
    out = capsys.readouterr().out
    assert code == 0, out
    assert not store.exists() and files_under(store) == []
    assert files_under(records.engagement_dir(OTHER))
    entry = audit.read(ENGAGEMENT)[-1]
    assert entry["kind"] == audit.CLOSED and entry["data"]["shred"] == {"status": "complete"}
    assert entry["data"]["purges"] == [name for name, _purge in close.PURGES]
    # The output names what close cannot reach, agent client transcripts included (GA-245), and the manual step.
    for unreached in close.UNREACHED:
        assert unreached in out
    assert "agent client transcripts" in out and "knight-re" in out


@pytest.mark.parametrize("kind", ["start", "claim"])
def test_close_refuses_with_an_open_start_or_claim(home, tmp_path, keys, idle_daemons, kind):
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    halted(ENGAGEMENT)
    # Written after the halt, so no halt reached it.
    if kind == "start":
        work = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"call_id": "a" * 32, "run_id": "r2", "lane": "scout", "tool": "nmap"})
        said = f"the call started at audit chain entry {work['seq']} is still open"
    else:
        work = audit.append(ENGAGEMENT, decision.CLAIM, {"plan_sha256": "a" * 64, "plan_entry": 0, "rank": 1, "key": "scout/nmap",
                                                        "target": TARGET, "run_id": "r2"})
        said = f"the claim at audit chain entry {work['seq']} is still open"
    before = audit.chain_path(ENGAGEMENT).read_bytes()
    with pytest.raises(audit.AuditError, match=said):
        closed(ENGAGEMENT, keys, verified)
    assert audit.chain_path(ENGAGEMENT).read_bytes() == before and files_under(records.engagement_dir(ENGAGEMENT))


def test_close_refuses_on_an_engagement_not_halted(home, tmp_path, keys):
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    before = audit.chain_path(ENGAGEMENT).read_bytes()
    with pytest.raises(audit.AuditError, match=f"engagement {ENGAGEMENT} is not halted; run: knight halt {ENGAGEMENT}"):
        closed(ENGAGEMENT, keys, verified)
    assert audit.chain_path(ENGAGEMENT).read_bytes() == before and files_under(records.engagement_dir(ENGAGEMENT))


def test_a_close_cut_short_finishes_on_the_next_run(two, keys, monkeypatch):
    # The entry lands first; a purge that fails leaves the rest for the next run, which signs nothing new.
    real = dict(close.PURGES)

    def cut(engagement):
        raise OSError("the disk went away")

    monkeypatch.setattr(close, "PURGES", tuple((name, cut if name == "sealed store" else purge) for name, purge in close.PURGES))
    first = closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert [name for name, _why in first.failed] == ["sealed store"] and "the disk went away" in first.failed[0][1]
    assert records.engagement_dir(ENGAGEMENT).exists() and not (records.keys_dir(ENGAGEMENT) / keystore.CARD).exists()
    monkeypatch.setattr(close, "PURGES", tuple(real.items()))
    again = closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert again.again and again.failed == [] and again.entry["seq"] == first.entry["seq"]
    assert not records.engagement_dir(ENGAGEMENT).exists()
    assert kinds(ENGAGEMENT).count(audit.CLOSED) == 1


def test_a_deleted_closed_marker_reopens_nothing(two, keys, monkeypatch):
    entry = closed(ENGAGEMENT, keys, two[ENGAGEMENT]).entry
    audit.closed_path(ENGAGEMENT).unlink()
    audit.halt_path(ENGAGEMENT).unlink()
    records.forget()
    assert not audit.halted(ENGAGEMENT)
    with pytest.raises(keystore.KeystoreError, match="closed"):
        keystore.ensure(ENGAGEMENT, scope=two[ENGAGEMENT])
    with pytest.raises(records.RecordError, match="closed"):
        records.write_run_record(ENGAGEMENT, "r3", "record.json", b"{}")
    call = {"engagement": ENGAGEMENT, "run_id": "r3", **SCAN}
    verdict = commit.check(audit.entries(ENGAGEMENT), call, nonce=None, ref=None, verified_scope=two[ENGAGEMENT], expect_entry=None)
    assert verdict.reason == audit.closed_refusal(ENGAGEMENT, entry)
    # A resume has nothing to lift, and with a halt file put back it is refused all the same.
    audit.halt(ENGAGEMENT, "again", "operator")
    with pytest.raises(audit.AuditError, match="closed"):
        audit.resume(ENGAGEMENT, two[ENGAGEMENT]["operator"], keys[0], keys[1], verified_scope=two[ENGAGEMENT])


def test_closing_leaves_a_sweep_of_another_engagement_free_to_delete(two, keys, home):
    # migrate's sweep read every migrated chain's writer card, so one closed engagement stopped every later migration
    # from deleting plaintext; a closed chain holds no card and needs none.
    from knight import migrate

    stamp = datetime.now(UTC).isoformat()
    audit.append(ENGAGEMENT, records.MIGRATED, {"sealed": {}, "already_sealed": 0, "missing": [], "plaintext_from": stamp,
                                                "plaintext_to": stamp})
    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    out = migrate.Outcome(OTHER, "file")
    migrate._sweep(out)
    assert out.unchecked == []


def test_the_closed_entry_records_a_partial_shred_after_a_migration(two, keys):
    # Question 14: plaintext written before the migration may survive in copies, so the shred says partial, with when.
    stamp = datetime.now(UTC).isoformat()
    audit.append(ENGAGEMENT, records.MIGRATED, {"sealed": {}, "already_sealed": 0, "missing": [], "plaintext_from": stamp,
                                                "plaintext_to": stamp})
    data = closed(ENGAGEMENT, keys, two[ENGAGEMENT]).entry["data"]
    assert data["shred"] == {"status": "partial", "plaintext_from": stamp, "plaintext_to": stamp}
    assert json.loads(data["statement"])["engagement"] == ENGAGEMENT


def test_close_names_the_backups_tmutil_could_not_keep_the_key_out_of(home, tmp_path, keys, idle_daemons, monkeypatch, capsys):
    # Failed before its fix: nothing excluded a store a run keyed, and close said nothing of it.
    fake = tmp_path / "tmutil"
    fake.write_text("#!/bin/sh\necho 'no Time Machine here' >&2\nexit 1\n")
    fake.chmod(0o755)
    monkeypatch.setattr(keystore, "TMUTIL", str(fake))
    path, verified = signed(tmp_path, keys)
    scanned(ENGAGEMENT, verified)
    halted(ENGAGEMENT)
    out = closed(ENGAGEMENT, keys, verified)
    store, kek = records.engagements_dir(), keystore.FileCustody.path()
    assert out.manual[0] == (f"Time Machine was not kept out of {store}: tmutil exited 1: no Time Machine here; nor out of "
                          f"{kek}: tmutil exited 1: no Time Machine here; a backup made since the key was made holds the "
                          "wrapped root and what unwraps it, and close cannot reach it: delete those backups by hand")


CANARY = b"canary-4b1d-plaintext-before-sealing"


def plaintext_home(tmp_path, keys):
    """lab-001 as it stood before sealing (a scan, a lookup, a raw reply, loot), migrated while another chain under
    audit/ does not verify, so the migration's sweep deleted nothing; then halted. Its verified scope."""
    import plaintext

    from knight import migrate

    verified = signed(tmp_path, keys)[1]
    plaintext.call(ENGAGEMENT, "r1", "nmap", TARGET, NMAP + CANARY)
    plaintext.facts(ENGAGEMENT, "o1", "example.com", [{"kind": "name", "value": CANARY.decode(), "candidate": True}])
    plaintext.raw_reply(ENGAGEMENT, b"reply " + CANARY)
    plaintext.secret(ENGAGEMENT, "password", CANARY.decode())
    broken = audit.chain_path("lab-009")
    broken.parent.mkdir(parents=True, exist_ok=True)
    broken.write_text("this line is no audit entry\n")
    out = migrate.migrate(ENGAGEMENT, keystore.FileCustody(), scope=verified)
    assert out.entry is not None and out.unchecked and out.deleted == []
    halted(ENGAGEMENT)
    records.forget()
    return verified


def holding(home, needle):
    return [p for p in files_under(home) if needle in p.read_bytes()]


def test_close_after_a_migration_whose_sweep_deleted_nothing_leaves_no_plaintext_of_the_engagement(home, tmp_path, keys, idle_daemons):
    # Failed before its fix: close removed the sealed store and the plaintext loot folder, and left the
    # plaintext output, run record and facts record in clear, and raw.key beside the raw reply it opens.
    verified = plaintext_home(tmp_path, keys)
    assert holding(home, CANARY)
    out = closed(ENGAGEMENT, keys, verified)
    assert out.failed == []
    assert holding(home, CANARY) == []
    left = [p.name for p in files_under(home)]
    for name in ("raw.key", "token.key", "handle.key"):
        assert name not in left
    assert not (home / "osint" / ENGAGEMENT).exists() and not (home / "loot" / ENGAGEMENT).exists()


def test_close_keeps_plaintext_another_open_chain_still_names_and_says_which(home, tmp_path, keys, idle_daemons, capsys):
    # Failed before its fix: output identical across engagements is one plaintext file, so close keeps
    # what an unmigrated engagement still needs and names the command that seals it there.
    import plaintext

    plaintext.call(OTHER, "r2", "nmap", TARGET, NMAP + CANARY)
    verified = plaintext_home(tmp_path, keys)
    shared = home / "evidence" / audit.entries(OTHER)[-1]["data"]["evidence_sha256"]
    out = closed(ENGAGEMENT, keys, verified)
    assert shared.exists() and not (home / "runs" / "r1").exists() and (home / "runs" / "r2").exists()
    assert (f"{shared} is still named by {OTHER}; run: knight evidence migrate {OTHER} --scope <its signed scope> --pub "
            "<the operator's public key>") in out.manual


def test_migrate_on_a_closed_engagement_sweeps_without_its_card(home, tmp_path, keys, idle_daemons, capsys):
    # Failed before its fix: migrate asked for the writer card first, which a closed engagement no
    # longer has, so a rerun could never finish the cleanup close left.
    verified = plaintext_home(tmp_path, keys)
    closed(ENGAGEMENT, keys, verified)
    audit.chain_path("lab-009").unlink()
    capsys.readouterr()
    code = cli.main(["evidence", "migrate", ENGAGEMENT, "--scope", str(tmp_path / f"{ENGAGEMENT}.yaml"), "--pub", str(keys[1])])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    assert "refuse" not in captured.err and f"{ENGAGEMENT} is closed; nothing to seal" in captured.out


def test_close_names_the_plans_it_keeps_and_claims_no_complete_shred(two, keys, tmp_path, capsys):
    # Failed before its fix: plans/<engagement>/ holds the graph a plan read, in plaintext (plans of an older Knight;
    # later ones are sealed in the engagement's folder), and close never named it while it said the shred was complete for everything Knight kept on this disk.
    plans = records.home() / "plans" / ENGAGEMENT
    plans.mkdir(parents=True)
    (plans / "plan.json").write_text("{}")
    out = closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert out.plans == plans
    capsys.readouterr()
    path = tmp_path / f"{ENGAGEMENT}.yaml"
    assert cli.main(["engagement", "close", ENGAGEMENT, "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1])]) == 0
    printed = capsys.readouterr().out
    assert f"kept: the plans in {plans}, written by an older Knight and plaintext;" in printed
    assert "until slice 2.2 seals them" not in printed
    assert "Plans sealed since lie in the engagement's folder, which is part of the sealed store row: they are gone once that row is purged" in printed
    assert "sealed store purged above" not in printed
    assert "shred complete for what Knight kept on this disk" not in printed



def test_close_needs_the_signer_policy_of_the_scope(home, tmp_path, keys, idle_daemons, monkeypatch, capsys):
    # With passkey approvers pinned, the key file alone shreds nothing, as for a hold release; no
    # close test had a scope with approvers.
    import shutil

    from softauth import SoftAuthenticator

    from knight import authenticator, passkey

    owner = SoftAuthenticator()
    path = tmp_path / "enrolled.yaml"
    shutil.copy(ROOT / "examples" / "scope" / "lab.yaml", path)
    scope.add_approver(path, owner.approver("laptop"))
    scope.sign(path, keys[0], owner.signer())
    verified = scope.verify(path, keys[1])
    scanned(ENGAGEMENT, verified)
    halted(ENGAGEMENT)
    before = audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT))

    def no_authenticator(method):
        def sign(document, approvers, summary):
            raise passkey.PasskeyError("no authenticator answered")

        return sign

    monkeypatch.setattr(authenticator, "signer", no_authenticator)
    args = ["engagement", "close", ENGAGEMENT, "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1])]
    assert cli.main(args) == 2
    assert "no authenticator answered" in capsys.readouterr().err
    assert cli.main([*args, "--no-passkey"]) == 2
    assert "does not accept the key file alone" in capsys.readouterr().err
    with pytest.raises(audit.AuditError, match="needs a passkey signature from a listed approver to close an engagement"):
        closed(ENGAGEMENT, keys, verified)
    other = tmp_path / "other.key", tmp_path / "other.pub"
    scope.generate_key(*other)
    with pytest.raises(audit.AuditError, match="the private key does not match the operator's public key"):
        close.close(ENGAGEMENT, verified["operator"], other[0], keys[1], verified_scope=verified, passkey_signer=owner.signer())
    assert (audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT))) == before
    out = close.close(ENGAGEMENT, verified["operator"], keys[0], keys[1], verified_scope=verified, passkey_signer=owner.signer())
    assert out.entry["data"]["signer"]["kind"] == passkey.WEBAUTHN and not records.engagement_dir(ENGAGEMENT).exists()


def test_close_refuses_an_engagement_whose_records_were_never_sealed(home, tmp_path, keys, idle_daemons):
    # No test reached this refusal. A chain naming plaintext records with no migration is refused with
    # the command that seals them, and nothing changes.
    import plaintext

    verified = signed(tmp_path, keys)[1]
    plaintext.call(ENGAGEMENT, "r1", "nmap", TARGET, NMAP)
    halted(ENGAGEMENT)
    before = audit.chain_path(ENGAGEMENT).read_bytes(), plaintext.files()
    with pytest.raises(audit.AuditError, match=f"run: knight evidence migrate {ENGAGEMENT}"):
        closed(ENGAGEMENT, keys, verified)
    assert (audit.chain_path(ENGAGEMENT).read_bytes(), plaintext.files()) == before


@pytest.mark.parametrize("kind", ["keychain", "file"])
def test_close_refuses_a_key_kept_under_a_custody_that_cannot_destroy_it(home, tmp_path, keys, idle_daemons, monkeypatch, kind):
    # No test reached this refusal. A custody kind this version does not have, or one that cannot
    # destroy its root, would let close claim a shred while the root survives.
    verified = signed(tmp_path, keys)[1]
    if kind == "file":
        class Kept(keystore.FileCustody):
            can_destroy = False

        scanned(ENGAGEMENT, verified)
        monkeypatch.setitem(close.CUSTODIES, "file", Kept)
    else:
        # A key entry from a build that had a keychain kind: this version has none, so it cannot destroy the root.
        audit.append(ENGAGEMENT, keystore.KEY, {"custody": "keychain", "suite": 1, "fingerprint": "0" * 64})
    halted(ENGAGEMENT)
    before = audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT))
    with pytest.raises(audit.AuditError, match=f"the evidence key of {ENGAGEMENT} is kept under '{kind}' custody, which cannot destroy it"):
        closed(ENGAGEMENT, keys, verified)
    assert (audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT))) == before
    assert (records.keys_dir(ENGAGEMENT) / keystore.WRAPPED).exists() == (kind == "file")


@contextlib.contextmanager
def live_call(engagement):
    """A call id whose lease another process holds for the length of the block, as a knight run mid-call does."""
    from knight import reconcile

    call_id = secrets.token_hex(16)
    held_r, held_w = os.pipe()
    done_r, done_w = os.pipe()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        pid = os.fork()
    if pid == 0:
        try:
            with reconcile.lease(engagement, call_id):
                os.write(held_w, b"1")
                os.read(done_r, 1)
        finally:
            os._exit(0)
    try:
        assert os.read(held_r, 1) == b"1"
        yield call_id
    finally:
        os.write(done_w, b"1")
        os.waitpid(pid, 0)


def test_close_refuses_while_a_call_holds_its_lease(home, tmp_path, keys, idle_daemons):
    # Failed before its fix: a halt that reached the daemon closes the call's start in the chain while
    # the knight run process still holds the call's lease and is about to write its record, so close shredded the store
    # and that process put it back with a call entry after engagement_closed.
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    with live_call(ENGAGEMENT) as call_id:
        audit.append(ENGAGEMENT, audit.CALL_STARTED, {"call_id": call_id, "run_id": "r2", "lane": "scout", "tool": "nmap"})
        halted(ENGAGEMENT)
        assert audit.open_starts(audit.entries(ENGAGEMENT)) == []
        before = audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT))
        with pytest.raises(audit.AuditError, match=f"call {call_id} of engagement {ENGAGEMENT} still runs in a live "
                                                   "process, which holds its lease; wait for it to return"):
            closed(ENGAGEMENT, keys, verified)
        assert (audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT))) == before
    # Once that process has returned, its lease is free and close goes on.
    assert closed(ENGAGEMENT, keys, verified).entry["kind"] == audit.CLOSED


def test_a_writer_holding_a_card_from_before_close_writes_nothing_after_it(two, keys):
    # Failed before its fix: a knight run in another process passes keystore.ensure after the halt,
    # which caches the writer card, and is refused as halted after close. Its write_record recreated the purged store
    # through the cached card and appended a call entry after engagement_closed.
    card = keystore.ensure(ENGAGEMENT, scope=two[ENGAGEMENT])
    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    keystore._ENSURED[(str(records.home()), ENGAGEMENT)] = card
    refused = run.Result("refused", {"engagement": ENGAGEMENT, "run_id": "r2", **SCAN}, reasons=["halted"],
                         failure_class="policy")
    with pytest.raises(records.RecordError, match=f"engagement {ENGAGEMENT} was closed at audit chain entry"):
        run.write_record(refused, {})
    assert not records.engagement_dir(ENGAGEMENT).exists()
    assert kinds(ENGAGEMENT)[-1] == audit.CLOSED


@pytest.mark.parametrize("started", [True, False])
def test_the_chain_takes_no_call_or_query_after_engagement_closed(two, keys, started):
    # Failed before its fix: one_outcome refused only a second outcome, and a call with no start was
    # appended with no check at all, so a call that outlived close extended a closed chain. The closed marker is
    # deleted, as in the moment between the entry and the marker, so only the chain can refuse.
    from knight import osint

    start = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"call_id": "b" * 32, "run_id": "r2", "lane": "scout", "tool": "nmap"})
    # A halt that reached the daemon closes the start in the chain, while its process may still be on its way.
    audit.halt(ENGAGEMENT, "again", "operator")
    entry = closed(ENGAGEMENT, keys, two[ENGAGEMENT]).entry
    audit.closed_path(ENGAGEMENT).unlink(missing_ok=True)
    before = audit.chain_path(ENGAGEMENT).read_bytes()
    extra = {"start_entry": start["seq"], "call_id": "b" * 32} if started else {}
    result = run.Result("done", {"engagement": ENGAGEMENT, "run_id": "r2", **SCAN})
    with pytest.raises(audit.AuditError, match=audit.closed_refusal(ENGAGEMENT, entry)):
        run._record_call(result, extra, Path("late.json"), "0" * 64)
    lookup = {"engagement": ENGAGEMENT, "run_id": "r2", "tool": "crtsh", "subject_kind": "domain", "subject": "example.com",
              **({"start_entry": start["seq"]} if started else {})}
    with pytest.raises(audit.AuditError, match=audit.closed_refusal(ENGAGEMENT, entry)):
        osint._query(lookup, call_id="b" * 32 if started else None, status="refused")
    assert audit.chain_path(ENGAGEMENT).read_bytes() == before


def enrolled(tmp_path, keys):
    """The lab scope with a passkey approver pinned and signed: the authenticator, and the verified scope."""
    import shutil

    from softauth import SoftAuthenticator

    owner = SoftAuthenticator()
    path = tmp_path / "enrolled.yaml"
    shutil.copy(ROOT / "examples" / "scope" / "lab.yaml", path)
    scope.add_approver(path, owner.approver("laptop"))
    scope.sign(path, keys[0], owner.signer())
    return owner, scope.verify(path, keys[1])


@pytest.mark.parametrize("lands", ["legal hold", "second halt"])
def test_an_entry_that_lands_while_a_close_is_signed_refuses_it(home, tmp_path, keys, idle_daemons, lands):
    # Failed before its fix: with the recheck under the chain's lock removed every close test passed,
    # and an entry that refused nothing landed under an engagement_closed whose head was not the one its signature named.
    owner, verified = enrolled(tmp_path, keys)
    scanned(ENGAGEMENT, verified)
    halted(ENGAGEMENT)
    store = files_under(records.engagement_dir(ENGAGEMENT))
    landed = []

    def late(document, approvers, summary):
        if lands == "legal hold":
            landed.append(audit.append(ENGAGEMENT, "call", {"status": "refused", "run_id": "r2", "target": "192.0.2.10",
                                                            "reasons": ["fixed"], "failure_class": "target_caused"}))
        else:
            audit.halt(ENGAGEMENT, "again", "operator")
            landed.append(audit.read(ENGAGEMENT)[-1])
        return owner.signer()(document, approvers, summary)

    signing = audit.chain_path(ENGAGEMENT).read_bytes()
    said = (f"a legal hold stands on engagement {ENGAGEMENT}" if lands == "legal hold" else
            f"the audit chain of {ENGAGEMENT} moved while this close was signed")
    with pytest.raises(audit.AuditError, match=said):
        close.close(ENGAGEMENT, verified["operator"], keys[0], keys[1], verified_scope=verified, passkey_signer=late)
    after = audit.chain_path(ENGAGEMENT).read_bytes()
    assert after.startswith(signing) and after.count(b"\n") == signing.count(b"\n") + 1
    assert audit.CLOSED not in kinds(ENGAGEMENT) and files_under(records.engagement_dir(ENGAGEMENT)) == store
    if lands == "second halt":
        # Signed again over the head that now stands, the close goes through and records the head its signature names.
        out = close.close(ENGAGEMENT, verified["operator"], keys[0], keys[1], verified_scope=verified,
                          passkey_signer=owner.signer())
        assert out.entry["data"]["head"] == json.loads(out.entry["data"]["statement"])["head"]
        assert out.entry["data"]["head"]["seq"] == landed[0]["seq"]
