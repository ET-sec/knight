"""knight evidence migrate: an engagement's records written before its evidence was sealed, sealed under its own key.

tests/plaintext.py writes the layout of an older Knight (plaintext output and run records shared by every
engagement, and each engagement's OSINT and loot folders with their own keys), and reads it as Knight read it then. Each
test starts from that layout and runs the command as an operator would. Time Machine's tmutil is faked: the fake logs
what it was asked, and nothing reaches the real one.
"""

import hashlib
import os
import stat
from pathlib import Path

import pytest
import yaml
from opabin import needs_opa

import plaintext
from knight import audit, cli, decision, evidence, findings, graph, keystore, loot, osint, parse, plan, records, scope

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "scope" / "lab.yaml"
NMAP = ROOT / "tests" / "fixtures" / "nmap" / "juice-shop.xml"
ZAP = ROOT / "tests" / "fixtures" / "zap" / "juice-shop-baseline.json"
ENGAGEMENT = "lab-001"
TARGET = "juice-shop.lab.test"
ZAP_CALL = {"profile": "baseline", "inputs": {"scheme": "http", "port": 3000, "spider_minutes": 1, "max_depth": 3}}


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


@pytest.fixture(autouse=True)
def tmutil(tmp_path, monkeypatch):
    """A tmutil that logs its arguments, one call a line, and succeeds."""
    log = tmp_path / "tmutil.log"
    fake = tmp_path / "tmutil"
    fake.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{log}"\n')
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setattr(keystore, "TMUTIL", str(fake))
    return log


@pytest.fixture
def keys(tmp_path):
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    return private, public


def signed(tmp_path, keys, engagement=ENGAGEMENT) -> Path:
    """The lab scope for `engagement`, signed by the operator."""
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["engagement"] = engagement
    path = tmp_path / f"{engagement}.yaml"
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, keys[0])
    return path


def migrated(tmp_path, keys, engagement=ENGAGEMENT) -> int:
    code = cli.main(["evidence", "migrate", engagement, "--scope", str(signed(tmp_path, keys, engagement)), "--pub", str(keys[1])])
    records.forget()
    return code


def nmap_scan(engagement=ENGAGEMENT, run_id="r1"):
    data = NMAP.read_bytes()
    assets = [{"target": TARGET, **a} for a in parse.parse("nmap_xml_v1", data)]
    return plaintext.call(engagement, run_id, "nmap", TARGET, data, inputs={"port_profile": "top100"}, assets=assets)


def zap_scan(engagement=ENGAGEMENT, run_id="z1"):
    data = ZAP.read_bytes()
    alerts = [{"target": TARGET, **a} for a in parse.zap_json_v1(data)]
    return plaintext.call(engagement, run_id, "zap", TARGET, data, lane="web", alerts=alerts, stderr=b"zap warned\n",
                          extra={"origin": {"scheme": "http", "port": 3000}}, **ZAP_CALL)


def lookup(engagement=ENGAGEMENT, run_id="o1"):
    found = [{"kind": "name", "value": "www.example.com", "candidate": True,
              "provenance": {"source": "crtsh", "subject_kind": "domain", "subject": "example.com", "destination": "crt.sh", "queries": []}}]
    return plaintext.facts(engagement, run_id, "example.com", found)


def kinds(engagement=ENGAGEMENT):
    return [e["kind"] for e in audit.entries(engagement)]


def last(kind, engagement=ENGAGEMENT):
    return [e for e in audit.entries(engagement) if e["kind"] == kind][-1]


@needs_opa
def test_migration_keeps_graph_findings_and_plan_check_identical(home, tmp_path, keys, monkeypatch):
    # Exit criterion (failed before its fix: there was no migrate command). What the graph, the findings, the
    # OSINT facts and a plan said from the plaintext records is what they say from the sealed ones, at the same head.
    nmap_scan()
    zap_scan()
    lookup()
    with plaintext.reading():
        before = graph.build(ENGAGEMENT)
        found = findings.collect(ENGAGEMENT)
        facts = osint.records(ENGAGEMENT)
        # A plan refuses an engagement that has not migrated before it reads anything, because its file
        # could not be sealed; the plan made here is the one the plaintext records gave, so that check is skipped.
        with monkeypatch.context() as patched:
            patched.setattr(records, "plan_key", lambda engagement, verified: [])
            doc = plan.make(ENGAGEMENT, signed(tmp_path, keys), keys[1])
    head = before["chain_head"]["seq"]
    assert before["nodes"] and found and facts
    assert migrated(tmp_path, keys) == 0
    assert graph.build(ENGAGEMENT, upto=head) == before
    assert findings.collect(ENGAGEMENT, upto=head) == found
    assert records.open(ENGAGEMENT).vouched_osint(upto=head) == facts
    assert plan.check(doc, keys[1]) == []
    against = plan.against_chain(doc)
    assert against is not None and against["problems"] == [] and against["behind"] == 0
    assert plaintext.files() == []


def test_the_migration_entry_leaves_plans_current(home, tmp_path, keys):
    # Slice 2.1 (failed before its fix: evidence_migrated was not in decision.NO_FACT, so a plan made before the
    # migration read one entry behind after it). Sealing records changes no fact a plan was made from.
    nmap_scan()
    entries = audit.entries(ENGAGEMENT)
    head = {"seq": entries[-1]["seq"], "hash": entries[-1]["hash"]}
    assert migrated(tmp_path, keys) == 0
    assert kinds()[-2:] == [keystore.KEY, records.MIGRATED]
    assert decision.moved(audit.entries(ENGAGEMENT), head) == []


def test_plaintext_another_chain_still_names_is_kept(home, tmp_path, keys, capsys):
    # Failed before its fix: there was no migrate command. Identical output was kept once for every
    # engagement, so a file one chain names may be named by another that has not migrated: it stays until that one has.
    nmap_scan("lab-001", "r1")
    nmap_scan("lab-002", "r2")
    shared = plaintext.root() / "evidence" / last("call", "lab-001")["data"]["evidence_sha256"]
    capsys.readouterr()
    assert migrated(tmp_path, keys, "lab-001") == 0
    out = capsys.readouterr().out
    assert shared.exists() and "lab-002" in out and "run: knight evidence migrate lab-002 --scope <its signed scope> --pub <the operator's public key>" in out
    assert not (plaintext.root() / "runs" / "r1").exists() and (plaintext.root() / "runs" / "r2").exists()
    assert graph.build("lab-001")["nodes"]
    assert migrated(tmp_path, keys, "lab-002") == 0
    assert plaintext.files() == []
    assert graph.build("lab-002")["nodes"] == graph.build("lab-001")["nodes"]


def test_a_migration_cut_short_finishes_on_the_next_run(home, tmp_path, keys, monkeypatch):
    # Failed before its fix: there was no migrate command. A migration stopped between its key and its
    # entry leaves every plaintext file in place, readers and runs refused, and the next run seals what is left.
    nmap_scan()
    zap_scan()
    lookup()
    files = plaintext.files()
    seal = records.seal_plaintext
    sealed = []

    def stopped(engagement, card, item):
        if sealed:
            raise KeyboardInterrupt
        sealed.append(item)
        return seal(engagement, card, item)

    monkeypatch.setattr(records, "seal_plaintext", stopped)
    with pytest.raises(KeyboardInterrupt):
        migrated(tmp_path, keys)
    monkeypatch.setattr(records, "seal_plaintext", seal)
    assert keystore.KEY in kinds() and records.MIGRATED not in kinds()
    assert plaintext.files() == files
    with pytest.raises(graph.GraphError, match=f"run: knight evidence migrate {ENGAGEMENT}"):
        graph.build(ENGAGEMENT)
    with pytest.raises(keystore.KeystoreError, match=f"run: knight evidence migrate {ENGAGEMENT}"):
        keystore.ensure(ENGAGEMENT, scope=scope.verify(signed(tmp_path, keys), keys[1]))
    assert migrated(tmp_path, keys) == 0
    assert kinds().count(keystore.KEY) == 1 and kinds().count(records.MIGRATED) == 1
    assert last(records.MIGRATED)["data"]["already_sealed"] == 1
    assert plaintext.files() == []
    assert graph.build(ENGAGEMENT)["nodes"] and findings.collect(ENGAGEMENT) and osint.records(ENGAGEMENT)
    assert migrated(tmp_path, keys) == 0
    assert kinds().count(records.MIGRATED) == 1


@needs_opa
def test_a_migration_cut_at_its_key_line_finishes_on_the_next_run(home, tmp_path, keys, monkeypatch):
    # Failed before the mend: the chain holds the plaintext calls' entries before
    # the key, so the key files a cut at the evidence_key line left were refused on every later migration, and the
    # plaintext stayed unsealed.
    nmap_scan()
    lookup()
    files = plaintext.files()
    real = audit._write_entry

    def write(fd, line, length, folder):
        if b'"kind": "evidence_key"' in line:
            raise KeyboardInterrupt
        return real(fd, line, length, folder)

    with monkeypatch.context() as patch:
        patch.setattr(audit, "_write_entry", write)
        with pytest.raises(KeyboardInterrupt):
            migrated(tmp_path, keys)
    assert keystore.KEY not in kinds() and plaintext.files() == files
    assert migrated(tmp_path, keys) == 0
    assert kinds().count(keystore.KEY) == 1 and kinds().count(records.MIGRATED) == 1
    assert plaintext.files() == []


def test_migration_excludes_the_store_from_time_machine(home, tmp_path, keys, tmutil):
    # Failed before its fix: there was no migrate command. The sealed store and the key encryption key of
    # file custody are kept out of Time Machine, and the store's folder keeps Spotlight out by its name.
    nmap_scan()
    assert migrated(tmp_path, keys) == 0
    folder = records.engagement_dir(ENGAGEMENT)
    assert folder.is_dir() and folder.name == f"{ENGAGEMENT}.noindex"
    # Once when the migration makes the key (keystore.create), and once more as it finishes.
    assert tmutil.read_text().splitlines() == [f"addexclusion {folder.parent}", f"addexclusion {keystore.FileCustody.path()}"] * 2


def test_migration_excludes_the_key_encryption_key_file_whatever_knight_toml_names_now(home, tmp_path, keys, tmutil):
    # Failed before its fix: _exclude chose the key encryption key by the custody knight.toml names
    # now, so a home that moved to passphrase custody left the kek.file older roots are wrapped under in backups.
    nmap_scan()
    assert migrated(tmp_path, keys) == 0
    (home / "knight.toml").write_text('[evidence]\ncustody = "passphrase"\n')
    tmutil.unlink()
    assert migrated(tmp_path, keys) == 0
    assert tmutil.read_text().splitlines() == [f"addexclusion {records.engagements_dir()}", f"addexclusion {keystore.FileCustody.path()}"]


def test_tokens_and_loot_handles_made_before_migration_still_link(home, tmp_path, keys):
    # A pin (failed before its fix: there was no migrate command). The token key and the loot handle key an
    # engagement kept before sealing are carried into its writer card, so a person and a secret seen after the
    # migration get the token and the handle they got before it. Raw replies and loot are sealed under keyed names.
    tokens = plaintext.token_key(ENGAGEMENT)
    handles = plaintext.handle_key(ENGAGEMENT)
    reply = b'[{"name_value": "www.example.com"}]'
    digest = plaintext.raw_reply(ENGAGEMENT, reply)
    handle = plaintext.secret(ENGAGEMENT, "password", "hunter2")
    body = (plaintext.root() / "loot" / ENGAGEMENT / f"{handle}.json").read_bytes()
    lookup()
    assert migrated(tmp_path, keys) == 0
    assert osint.token_key(ENGAGEMENT) == tokens
    assert loot.handle(ENGAGEMENT, "password", "hunter2") == handle
    assert osint.read_raw(ENGAGEMENT, digest) == reply
    card = keystore.writer_card(ENGAGEMENT)
    assert last(keystore.KEY)["data"]["carried"] == ["loot-handles", "tokens"]
    with keystore.unwrapped(ENGAGEMENT, keystore.configured()) as unwrapped:
        blob = records.loot_path(ENGAGEMENT, card.name_key, handle).read_bytes()
        assert evidence.open_(unwrapped.private_key, blob, evidence.Header(ENGAGEMENT, records.LOOT),
                              hashlib.sha256(body).hexdigest()) == body
    assert card.token_key == tokens and card.loot_key == handles
    assert plaintext.files() == []


def test_a_record_changed_after_it_was_written_stops_the_migration(home, tmp_path, keys, capsys):
    # Failed before its fix: there was no migrate command. Each file is sealed only once it matches the
    # hash its chain entry holds; one that does not is named, nothing is marked migrated and no plaintext is deleted.
    record = nmap_scan()
    record.write_bytes(record.read_bytes().replace(b"juice-shop", b"juice-shoq"))
    files = plaintext.files()
    capsys.readouterr()
    assert migrated(tmp_path, keys) == 2
    assert record.name in capsys.readouterr().err
    assert records.MIGRATED not in kinds() and plaintext.files() == files


def test_an_engagement_with_nothing_to_seal_gets_its_key_and_no_entry(home, tmp_path, keys, capsys):
    # Slice 2.1: under passphrase custody a run sends an engagement with no key here to make one with the operator
    # there (keystore.ensure). With no plaintext the command makes the key and appends no migration entry.
    assert migrated(tmp_path, keys) == 0
    assert kinds() == [keystore.KEY]
    assert migrated(tmp_path, keys) == 0
    assert kinds() == [keystore.KEY]
    assert "nothing to seal" in capsys.readouterr().out


def test_migrate_reads_the_passphrase_from_the_descriptor_it_is_given(home, tmp_path, keys):
    # Failed before its fix: the test custody stand-in answered passphrase custody with the test
    # passphrase and dropped the --passphrase-fd source, so the descriptor was never read and no test showed it was.
    home.mkdir(parents=True, exist_ok=True)
    (home / "knight.toml").write_text('[evidence]\ncustody = "passphrase"\n')
    nmap_scan()
    read, write = os.pipe()
    os.write(write, b"a passphrase on a pipe\n")
    os.close(write)
    code = cli.main(["evidence", "migrate", ENGAGEMENT, "--scope", str(signed(tmp_path, keys)), "--pub", str(keys[1]),
                     "--passphrase-fd", str(read)])
    records.forget()
    assert code == 0
    with keystore.unwrapped(ENGAGEMENT, keystore.PassphraseCustody(lambda new: b"a passphrase on a pipe")) as unwrapped:
        assert unwrapped.card == keystore.writer_card(ENGAGEMENT)
    with pytest.raises(keystore.KeystoreError, match="the passphrase does not open it"):
        with keystore.unwrapped(ENGAGEMENT, keystore.PassphraseCustody(lambda new: b"knight test passphrase")):
            pass


@pytest.mark.parametrize("left", ["raw reply", "loot", "token key"])
def test_an_engagement_whose_only_plaintext_is_raw_replies_loot_or_a_key_file_reads_as_unmigrated(home, tmp_path, keys, left):
    # Failed before its fix: a lookup whose replies were kept raw and gave no facts left only
    # osint_query entries in the chain, so the engagement read as migrated. A run made a fresh key beside raw.key and
    # the replies it opens, doctor said every engagement was sealed, and close later recorded a complete shred.
    from knight import doctor

    reply = b"a 503 body kept raw"
    digest = plaintext.raw_reply(ENGAGEMENT, reply) if left == "raw reply" else None
    if left == "loot":
        plaintext.secret(ENGAGEMENT, "password", "letmein")
    if left == "token key":
        plaintext.token_key(ENGAGEMENT)
    audit.append(ENGAGEMENT, osint.QUERY, {"run_id": "o1", "source": "crtsh", "status": "failed", "http_status": 503,
                                           "response_sha256": digest})
    verified = scope.verify(signed(tmp_path, keys), keys[1])
    with pytest.raises(keystore.KeystoreError, match=f"run: knight evidence migrate {ENGAGEMENT} --scope"):
        keystore.ensure(ENGAGEMENT, scope=verified)
    assert keystore.KEY not in kinds()
    with pytest.raises(records.RecordError, match=f"run: knight evidence migrate {ENGAGEMENT} --scope"):
        records.open(ENGAGEMENT).unlock()
    row = doctor.evidence_sealed()
    assert row.status == doctor.WARN and f"knight evidence migrate {ENGAGEMENT}" in row.detail, row
    assert migrated(tmp_path, keys) == 0
    assert records.MIGRATED in kinds() and plaintext.files() == []
    assert doctor.evidence_sealed().status == doctor.OK
    if digest is not None:
        assert last(records.MIGRATED)["data"]["sealed"][records.RAW] == 1
        assert records.open(ENGAGEMENT).sealed(digest) == reply
    keystore.ensure(ENGAGEMENT, scope=verified)
    assert kinds().count(keystore.KEY) == 1
