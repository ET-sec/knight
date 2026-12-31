"""src/knight/records.py reads a run record only when its bytes match the hash its audit chain entry holds and its shape is a record's.

mypy holds records.py to strict typing (pyproject.toml `[tool.mypy]`), and
its shape check was split so the record body it returns is known to be a
JSON object. The refusal it gives for a record of the wrong shape did not
change.
"""

import ast
import dataclasses
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tracemalloc
import unicodedata
from pathlib import Path

import conftest
import fakebackend
import pytest
import sealed
from opabin import needs_opa

from knight import audit, cli, doctor, evidence, findings, graph, keystore, migrate, osint, parse, queuestore, records, run, scope

ROOT = Path(__file__).resolve().parents[1]
ENGAGEMENT = "agent-0123456789ab"
NMAP = (b'<?xml version="1.0"?><nmaprun start="1"><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>'
        b'<ports><port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/></port></ports></host></nmaprun>')


def spy(monkeypatch, name: str) -> list:
    """Record every call to records.Reader.<name> as (engagement, *args), then call the real method."""
    real, seen = getattr(records.Reader, name, None), []

    def wrapped(self, *args, **kwargs):
        seen.append((self.engagement, *args))
        return real(self, *args, **kwargs)

    monkeypatch.setattr(records.Reader, name, wrapped, raising=False)
    return seen


# Each test below failed before its fix.


def test_records_imports_no_runner():
    tree = ast.parse((ROOT / "src" / "knight" / "records.py").read_text())
    imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module == "knight" for a in n.names}
    imported |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert "run" not in imported and "knight.run" not in imported
    assert not hasattr(records, "run")


def test_the_graph_reads_every_record_through_records_py(monkeypatch):
    sealed.key(ENGAGEMENT)
    names = []
    for status in ("done", "done", "failed"):
        call = {"engagement": ENGAGEMENT, "run_id": "r1", "lane": "scout", "tool": "nmap", "profile": "service-scan",
                "target": "host.example.com", "resolved_address": "192.0.2.10"}
        result = run.Result(status=status, call=call)
        if status == "done" and not names:
            result.evidence_sha256 = run.store_evidence(ENGAGEMENT, NMAP)
            result.assets = [{"target": "host.example.com", **a} for a in parse.parse("nmap_xml_v1", NMAP)]
        names.append(run.write_record(result, {}).name)
    read, checked = spy(monkeypatch, "read_record"), spy(monkeypatch, "evidence_digest")
    built = graph.build(ENGAGEMENT)
    assert [n["id"] for n in built["nodes"] if n["kind"] == "service"] == ["service:host.example.com@192.0.2.10:80/tcp"]
    # Both finished calls are read through records.py, and the one with assets has its evidence checked there.
    assert sorted(data["record"] for _engagement, data in read) == sorted(names[:2])
    assert [name for _engagement, _body, name in checked] == [names[0]]


def test_knight_osint_list_reads_through_records_py(monkeypatch, capsys):
    raw = json.dumps({"engagement": ENGAGEMENT, "run_id": "r1", "source": "crtsh", "facts": [], "people": {}}).encode()
    sealed.key(ENGAGEMENT)
    records.write_osint_record(ENGAGEMENT, "20990101T000000000000Z-crtsh.json", raw)
    digest = run.store_evidence(ENGAGEMENT, raw)
    audit.append(ENGAGEMENT, osint.FACTS, {"run_id": "r1", "source": "crtsh", "record": "20990101T000000000000Z-crtsh.json",
                                         "record_sha256": digest, "evidence_sha256": digest})
    seen = spy(monkeypatch, "vouched_osint")
    assert cli.main(["osint", "list", ENGAGEMENT]) == 0
    assert seen == [(ENGAGEMENT,)]


# Each test below pins behavior this slice must keep.


@pytest.mark.parametrize("body", [[{"call": {"target": "192.0.2.10"}}], "a string", 7, None])
def test_a_record_that_is_a_json_list_is_refused_as_having_no_call(body):
    raw = json.dumps(body).encode()
    sealed.key(ENGAGEMENT)
    records.write_run_record(ENGAGEMENT, "run-1", "record.json", raw)
    entry = {"record": "record.json", "run_id": "run-1", "record_sha256": hashlib.sha256(raw).hexdigest(),
             "target": "192.0.2.10"}
    with pytest.raises(records.RecordError, match=r"^record record\.json has no call with a target$"):
        records.open(ENGAGEMENT).read_record(entry)


def _kept_call(asked, name="record.json", **entry):
    """A run record of a call for the target `asked`, sealed as run.write_record seals one, and its chain entry's data."""
    body = {"call": {"engagement": ENGAGEMENT, "run_id": "run-1", "lane": "scout", "tool": "nmap", "target": asked}}
    raw = json.dumps(body).encode()
    sealed.key(ENGAGEMENT)
    records.write_run_record(ENGAGEMENT, "run-1", name, raw)
    return body, {"record": name, "run_id": "run-1", "record_sha256": hashlib.sha256(raw).hexdigest(), "target": asked, "status": "refused", **entry}


@pytest.mark.parametrize("asked", [7, 1.5, True, ["juice-shop.lab.test"], {"host": "juice-shop.lab.test"}], ids=str)
def test_a_refused_call_whose_target_is_no_text_is_read_as_it_was_asked(asked):
    # Failed before: the record was refused, and with it every later report of the engagement.
    body, entry = _kept_call(asked)
    assert records.open(ENGAGEMENT).read_record(entry) == body


@pytest.mark.parametrize("entry", [{"status": "done"}, {"status": "failed"}, {"status": "halted"}, {"status": None}, {"target": 8}, {"target": 7.0},
                                   {"target": "7"}, {"target": None}], ids=str)
def test_a_target_that_is_no_text_is_refused_in_any_other_entry(entry):
    # Holds before the mend too: a call that was let through names its target in text, and the entry names the same one.
    _body, data = _kept_call(7, **entry)
    with pytest.raises(records.RecordError, match=r"^record record\.json has no call with a target$"):
        records.open(ENGAGEMENT).read_record(data)


SECRET_LIST = ["https://beside-the-token.example/?token=KNIGHTCANARYTYPED0001"]


@pytest.mark.parametrize("asked, words", [(SECRET_LIST, records.TYPED_SECRET), (SECRET_LIST, records.UNSEARCHED), (7, records.UNSEARCHED)], ids=str)
def test_a_refused_target_that_is_no_text_is_read_under_the_words_that_withhold_it(asked, words):
    # Failed before, as the test above. The words stand in the entry for a target that held a secret, or could not be searched.
    body, entry = _kept_call(asked, target=words)
    assert records.open(ENGAGEMENT).read_record(entry) == body


def test_the_words_for_a_secret_stand_for_no_target_that_holds_none():
    # Holds before the mend too.
    _body, data = _kept_call(["juice-shop.lab.test"], target=records.TYPED_SECRET)
    with pytest.raises(records.RecordError, match="has no call with a target$"):
        records.open(ENGAGEMENT).read_record(data)


def test_a_refused_target_that_is_missing_or_holds_a_secret_as_it_was_typed_is_still_refused():
    # Holds before the mend too: an older entry keeps such a list as it was typed, so a report made from it would print the secret.
    for n, asked in enumerate((None, SECRET_LIST)):
        _body, data = _kept_call(asked, name=f"record-{n}.json")
        with pytest.raises(records.RecordError, match="has no call with a target$"):
            records.open(ENGAGEMENT).read_record(data)


def test_a_refused_target_an_older_knight_kept_with_githubs_longer_token_is_read_as_it_was_and_todays_words_too():
    # The shape was learned after such entries had been written. Asked of one, it turned the entry down, and with it every report of the engagement.
    longer = "gh" + "s_" + "1234567_" + "eyJ" + "A" * 24 + ".eyJ" + "B" * 24 + "." + "C" * 32
    asked = [f"https://beside-the-token.example/hooks/{longer}"]
    for n, words in enumerate((asked, records.TYPED_SECRET)):
        body, entry = _kept_call(asked, name=f"record-{n}.json", target=words)
        assert records.open(ENGAGEMENT).read_record(entry) == body
    # What Knight writes today withholds it.
    from knight import loot
    assert loot.entry_text({"target": asked}, "target") == records.TYPED_SECRET


def files_under(home: Path) -> set[Path]:
    return {p for p in home.rglob("*") if p.is_file()} if home.exists() else set()


@pytest.mark.parametrize("digest", ["../token.key", "A" * 64, "a" * 63, "a" * 65, "", "a" * 63 + "/"])
def test_keep_sealed_and_sealed_refuse_a_digest_that_is_not_a_sha256_and_write_nothing(digest):
    home = records.home()
    (home / "token.key").parent.mkdir(parents=True, exist_ok=True)
    (home / "token.key").write_bytes(b"secret")
    before = files_under(home)
    with pytest.raises(records.RecordError, match="is not a SHA-256 in lower-case hexadecimal"):
        records.keep_sealed(ENGAGEMENT, digest, b"sealed bytes")
    with pytest.raises(records.RecordError, match="is not a SHA-256 in lower-case hexadecimal"):
        records.open(ENGAGEMENT).sealed(digest)
    assert files_under(home) == before
    assert not (records.osint_dir(ENGAGEMENT) / "raw").exists()


def test_keep_sealed_keeps_a_reply_sealed_under_raw_and_the_reader_opens_it():
    card = sealed.key(ENGAGEMENT)
    digest = hashlib.sha256(b"plain").hexdigest()
    path = records.keep_sealed(ENGAGEMENT, digest, b"plain")
    assert path == records.osint_dir(ENGAGEMENT) / "raw" / evidence.name(card.name_key, records.RAW, digest)
    assert b"plain" not in path.read_bytes()
    first = path.read_bytes()
    # One already kept stays as it is, and a reply that does not hash to its name is refused.
    assert records.keep_sealed(ENGAGEMENT, digest, b"plain") == path and path.read_bytes() == first
    with pytest.raises(records.RecordError, match="does not match its hash"):
        records.keep_sealed(ENGAGEMENT, digest, b"other")
    assert records.open(ENGAGEMENT).sealed(digest) == b"plain"


def test_write_run_record_returns_the_sha256_of_the_plaintext_it_sealed():
    raw = b'{"call": {}}\n'
    sealed.key(ENGAGEMENT)
    path, digest = records.write_run_record(ENGAGEMENT, "r1", "20990101T000000000000Z-nmap-done.json", raw)
    assert path == records.run_dir(ENGAGEMENT, "r1") / "20990101T000000000000Z-nmap-done.json"
    assert digest == hashlib.sha256(raw).hexdigest()
    assert raw not in path.read_bytes()
    assert records.open(ENGAGEMENT)._open(path.read_bytes(), records.RUN, digest) == raw


def test_write_osint_record_returns_the_sha256_of_the_plaintext_it_sealed():
    sealed.key(ENGAGEMENT)
    path, digest = records.write_osint_record(ENGAGEMENT, "20990101T000000000000Z-crtsh.json", b"{}")
    assert path == records.osint_dir(ENGAGEMENT) / "records" / "20990101T000000000000Z-crtsh.json"
    assert digest == hashlib.sha256(b"{}").hexdigest()
    assert records.open(ENGAGEMENT)._open(path.read_bytes(), records.FACTS, digest) == b"{}"


def test_the_path_helpers_name_folders_under_knight_home_and_refuse_ids_that_cannot_name_one():
    home, digest, name_key = records.home(), hashlib.sha256(b"x").hexdigest(), bytes(32)
    folder = home / "engagements" / f"{ENGAGEMENT}.noindex"
    assert records.evidence_path(ENGAGEMENT, name_key, digest) == folder / "evidence" / evidence.name(name_key, records.EVIDENCE, digest)
    assert records.run_dir(ENGAGEMENT, "r1") == folder / "runs" / "r1"
    assert records.osint_dir(ENGAGEMENT) == folder / "osint"
    assert records.loot_dir(ENGAGEMENT) == folder / "loot"
    handle = "L-" + "0" * 12
    assert records.loot_path(ENGAGEMENT, name_key, handle) == \
        folder / "loot" / evidence.name(name_key, records.LOOT, hashlib.sha256(handle.encode()).hexdigest())
    with pytest.raises(records.RecordError, match="is not L- and 12"):
        records.loot_path(ENGAGEMENT, name_key, "../handle.key")
    with pytest.raises(records.RecordError, match="is not a SHA-256"):
        records.evidence_path(ENGAGEMENT, name_key, "../token.key")
    with pytest.raises(records.RecordError, match="cannot name"):
        records.run_dir(ENGAGEMENT, "../r1")
    with pytest.raises(records.RecordError, match="cannot name"):
        records.run_dir("../" + ENGAGEMENT, "r1")
    with pytest.raises(records.RecordError, match="cannot name"):
        records.osint_dir("../" + ENGAGEMENT)
    with pytest.raises(records.RecordError, match="cannot name"):
        records.loot_dir("../" + ENGAGEMENT)


# --- Each engagement's evidence is sealed to its own key, and one reader opens it ---------------------
# Each test below failed before its fix: evidence, run records and facts records were plaintext files in folders every
# engagement shared, and the readers hashed what was on disk.

CANARY = b"KNIGHTCANARY0b7c41e9"
OTHER = "agent-ba9876543210"


def everything_under(home: Path) -> list[tuple[Path, bytes]]:
    return [(p, p.read_bytes()) for p in sorted(home.rglob("*")) if p.is_file()]


@needs_opa
def test_the_canary_never_lands_in_plaintext(tmp_path, monkeypatch):
    lab = tmp_path / "lab.yaml"
    lab.write_bytes((ROOT / "examples" / "scope" / "lab.yaml").read_bytes())
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    scope.sign(lab, private)
    verified = scope.verify(lab, public)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: (
        b'<nmaprun><host><address addr="172.18.0.2" addrtype="ipv4"/><ports><port protocol="tcp" portid="3000">'
        b'<state state="open"/><service name="http" product="' + CANARY + b'"/></port></ports></host></nmaprun>')
    call = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test",
            "inputs": {"port_profile": "top100"}}
    result = run.execute(call, verified, public)
    assert result.status == "done", result.reasons
    # No file under KNIGHT_HOME holds the canary, though the tool's output and the record that parsed it both do.
    held = [str(p.relative_to(records.home())) for p, data in everything_under(records.home()) if CANARY in data]
    assert held == []
    assert CANARY in sealed.evidence_bytes("lab-001", result.evidence_sha256)
    assert CANARY in sealed.raw(result.record)


def test_two_engagements_with_one_output_keep_two_objects():
    sealed.key(ENGAGEMENT)
    sealed.key(OTHER)
    assert run.store_evidence(ENGAGEMENT, NMAP) == run.store_evidence(OTHER, NMAP) == hashlib.sha256(NMAP).hexdigest()
    # The same output again in one engagement is kept once.
    run.store_evidence(ENGAGEMENT, NMAP)
    objects = sorted(p for p in records.home().rglob("*") if p.is_file() and p.parent.name == "evidence")
    assert [p.parent.parent.name for p in objects] == sorted([f"{ENGAGEMENT}.noindex", f"{OTHER}.noindex"])
    # Each is sealed to its own engagement: neither holds the output, and the names differ, keyed per engagement.
    assert all(NMAP not in p.read_bytes() for p in objects)
    assert objects[0].name != objects[1].name
    assert not (records.home() / "evidence").exists()
    assert sealed.evidence_bytes(ENGAGEMENT, hashlib.sha256(NMAP).hexdigest()) == NMAP


def test_run_records_live_under_their_engagement():
    written = []
    for engagement in (ENGAGEMENT, OTHER):
        sealed.key(engagement)
        call = {"engagement": engagement, "run_id": "r-1", "lane": "scout", "tool": "nmap", "target": "host.example.com"}
        written.append(run.write_record(run.Result("refused", call, reasons=["a reason"]), {}))
    assert [p.parent for p in written] == [records.engagement_dir(e) / "runs" / "r-1" for e in (ENGAGEMENT, OTHER)]
    assert not (records.home() / "runs").exists()
    assert all(b"a reason" not in p.read_bytes() for p in written)
    assert [sealed.body(p)["reasons"] for p in written] == [["a reason"], ["a reason"]]


def write_web_and_osint(engagement: str) -> dict[str, Path]:
    """A finished scan, a finished crawl with a page, and an OSINT facts record, each with its chain entry."""
    sealed.key(engagement)
    scan = run.Result("done", {"engagement": engagement, "run_id": "r1", "lane": "scout", "tool": "nmap", "profile": "service-scan",
                               "target": "host.example.com", "resolved_address": "192.0.2.10"})
    scan.evidence_sha256 = run.store_evidence(engagement, NMAP)
    scan.assets = [{"target": "host.example.com", **a} for a in parse.parse("nmap_xml_v1", NMAP)]
    page = {"target": "host.example.com", "path": "/", "status": 200, "url": "http://host.example.com:80/"}
    crawl = run.Result("done", {"engagement": engagement, "run_id": "r1", "lane": "web", "tool": "katana", "profile": "crawl",
                                "target": "host.example.com", "resolved_address": "192.0.2.10",
                                "inputs": {"scheme": "http", "port": 80}})
    crawl.evidence_sha256 = run.store_evidence(engagement, b"http://host.example.com:80/\n")
    crawl.pages = [page]
    facts = json.dumps({"engagement": engagement, "run_id": "r1", "source": "crtsh", "facts": [], "people": {}}).encode()
    path, digest = records.write_osint_record(engagement, "20990101T000000000000Z-crtsh.json", facts)
    run.store_evidence(engagement, facts)
    audit.append(engagement, osint.FACTS, {"run_id": "r1", "source": "crtsh", "record": path.name, "record_sha256": digest,
                                           "evidence_sha256": digest})
    return {"scan": run.write_record(scan, {}), "crawl": run.write_record(crawl, {}), "facts": path}


def test_every_reader_decrypts_then_checks_the_plaintext_hash():
    written = write_web_and_osint(ENGAGEMENT)
    # Nothing on disk is plaintext JSON, and every reader still reads it.
    assert all(not p.read_bytes().startswith(b"{") for p in written.values())
    built = graph.build(ENGAGEMENT)
    assert "service:host.example.com@192.0.2.10:80/tcp" in {n["id"] for n in built["nodes"]}
    assert findings.collect(ENGAGEMENT) == []
    assert [p["path"] for p in run.pages(ENGAGEMENT, "r1")] == ["/"]
    assert [a["port"] for a in run.assets(ENGAGEMENT, "r1")] == [80]
    assert [r["source"] for r in osint.records(ENGAGEMENT)] == ["crtsh"]
    # A record that opens under the engagement's key but holds other bytes than the chain hashed is refused by each.
    body = sealed.body(written["scan"])
    body["call"]["target"] = "other.example.com"
    sealed.write(written["scan"], json.dumps(body))
    for read in (lambda: graph.build(ENGAGEMENT), lambda: findings.collect(ENGAGEMENT), lambda: run.pages(ENGAGEMENT, "r1"),
                 lambda: run.assets(ENGAGEMENT, "r1")):
        with pytest.raises(Exception, match="does not match the hash in the audit chain; it was changed after the call"):
            read()
    sealed.write(written["facts"], b"{}")
    with pytest.raises(osint.OsintError, match="does not match the hash audit entry"):
        osint.records(ENGAGEMENT)


def test_a_reader_without_the_key_refuses_cleanly():
    write_web_and_osint(ENGAGEMENT)
    records.forget()
    keystore.FileCustody.path().unlink()
    for read in (lambda: graph.build(ENGAGEMENT), lambda: findings.collect(ENGAGEMENT), lambda: run.assets(ENGAGEMENT, "r1"),
                 lambda: osint.records(ENGAGEMENT)):
        with pytest.raises(Exception, match=f"^the evidence key for {ENGAGEMENT} is unavailable: .*no key encryption key"):
            read()
    # The chain alone still reads, and a reader that opens nothing needs no key.
    assert records.counted(ENGAGEMENT)[0] is not None
    with pytest.raises(records.RecordError, match=f"the evidence key for {ENGAGEMENT} is unavailable"):
        records.open(ENGAGEMENT).evidence_digest({"evidence_sha256": hashlib.sha256(NMAP).hexdigest()}, "r.json")


def test_an_unmigrated_engagement_is_refused_with_the_migrate_command():
    # A chain written before sealing: a call entry naming a plaintext record, and no evidence key.
    raw = json.dumps({"call": {"engagement": ENGAGEMENT, "run_id": "r1", "target": "host.example.com"}, "evidence_sha256": None}).encode()
    folder = records.home() / "runs" / "r1"
    folder.mkdir(parents=True)
    (folder / "old.json").write_bytes(raw)
    audit.append(ENGAGEMENT, "call", {"status": "done", "run_id": "r1", "target": "host.example.com", "evidence_sha256": None,
                                      "record": "old.json", "record_sha256": hashlib.sha256(raw).hexdigest()})
    # Failed before its fix: the command named left out --scope and --pub, which it cannot run without.
    command = re.escape(f"run: knight evidence migrate {ENGAGEMENT} --scope <its signed scope> --pub <the operator's public key>")
    with pytest.raises(graph.GraphError, match=command):
        graph.build(ENGAGEMENT)
    # Nor does a run make a key beside it: its writers would seal to a key the old records never had.
    with pytest.raises(keystore.KeystoreError, match=command):
        keystore.ensure(ENGAGEMENT, scope={"engagement": ENGAGEMENT})
    assert not records.engagement_dir(ENGAGEMENT).exists()


# --- The passphrase source a reader is given -----------------------------------------------------


def one_record(engagement: str = ENGAGEMENT) -> None:
    """One finished nmap call of `engagement`, its record and output sealed under the key it already has."""
    call = {"engagement": engagement, "run_id": "r1", "lane": "scout", "tool": "nmap", "profile": "service-scan",
            "target": "host.example.com", "resolved_address": "192.0.2.10"}
    result = run.Result(status="done", call=call)
    result.evidence_sha256 = run.store_evidence(engagement, NMAP)
    result.assets = [{"target": "host.example.com", **a} for a in parse.parse("nmap_xml_v1", NMAP)]
    run.write_record(result, {})


def custody_named(kind: str) -> None:
    settings = records.home() / "knight.toml"
    settings.parent.mkdir(parents=True, exist_ok=True)
    settings.write_text(f'[evidence]\ncustody = "{kind}"\n')


def test_a_read_command_under_passphrase_custody_asks_the_prompt_once(monkeypatch):
    # Failed before its fix: the test custody stand-in answered every passphrase kind itself and dropped the source
    # the reader passed, so nothing showed a reader asks the person at all.
    custody_named("passphrase")
    keystore.create(ENGAGEMENT, keystore.PassphraseCustody(lambda new: conftest.TEST_PASSPHRASE), scope={})
    one_record()
    records.forget()
    asked = []

    def prompt():
        return lambda new: asked.append(new) or conftest.TEST_PASSPHRASE

    monkeypatch.setattr(keystore, "passphrase_prompt", prompt)
    graph.build(ENGAGEMENT)
    graph.build(ENGAGEMENT)
    assert asked == [False]


def test_a_reader_takes_the_custody_kind_from_the_chain_not_from_knight_toml():
    # Failed before its fix: a reader built the custody knight.toml names now, so an engagement keyed
    # under file custody could not be read once knight.toml named passphrase, and the reverse.
    sealed.key(ENGAGEMENT)
    one_record()
    custody_named("passphrase")
    records.forget()
    assert [n["kind"] for n in graph.build(ENGAGEMENT)["nodes"]].count("service") == 1
    other = "agent-0123456789ac"
    keystore.create(other, keystore.PassphraseCustody(lambda new: conftest.TEST_PASSPHRASE), scope={})
    one_record(other)
    custody_named("file")
    records.forget()
    assert [n["kind"] for n in graph.build(other)["nodes"]].count("service") == 1


def test_knight_findings_reads_the_passphrase_from_a_descriptor_with_no_terminal(monkeypatch, capsys):
    # Failed before its fix: only knight evidence migrate took --passphrase-fd, so under passphrase
    # custody no read command could open evidence without a terminal, and the refusal named an option it did not take.
    custody_named("passphrase")
    keystore.create(ENGAGEMENT, keystore.PassphraseCustody(lambda new: b"a passphrase on a pipe"), scope={})
    one_record()
    records.forget()

    def no_prompt():
        raise AssertionError("a command given --passphrase-fd asked on the terminal")

    monkeypatch.setattr(keystore, "passphrase_prompt", no_prompt)
    read, write = os.pipe()
    os.write(write, b"a passphrase on a pipe\n")
    os.close(write)
    assert cli.main(["graph", ENGAGEMENT, "--passphrase-fd", str(read)]) == 0
    assert "service:host.example.com@192.0.2.10:80/tcp" in capsys.readouterr().out
    # The source lasts one command: the next one without the option goes back to the terminal.
    with pytest.raises(AssertionError, match="asked on the terminal"):
        records.passphrase()
    # Every command that opens a reader takes the option.
    parser = cli.build_parser()
    for argv in (["findings", ENGAGEMENT], ["pages", ENGAGEMENT, "r1"], ["assets", ENGAGEMENT, "r1"], ["osint", "list", ENGAGEMENT],
                 ["plan", ENGAGEMENT], ["verify", ENGAGEMENT, "--scope", "s", "--pub", "p", "--run-id", "v1"],
                 ["report", "render", ENGAGEMENT, "--scope", "s", "--pub", "p", "--notes", "n"],
                 ["report", "lint", "f", "--engagement", ENGAGEMENT, "--scope", "s", "--pub", "p", "--notes", "n"],
                 ["report", "sign", ENGAGEMENT, "--full", "f", "--sanitized", "s", "--notes", "n", "--scope", "s", "--key", "k", "--pub", "p"],
                 ["approve", "--scope", "s", "--key", "k", "--out", "o"], ["run", "--scope", "s", "--pub", "p"]):
        assert parser.parse_args([*argv, "--passphrase-fd", "7"]).passphrase_fd == 7, argv
    assert cli._findings_reject_parser().parse_args([ENGAGEMENT, "F-1", "--reason", "r", "--scope", "s", "--key", "k", "--pub", "p",
                                                     "--passphrase-fd", "7"]).passphrase_fd == 7


def test_a_passphrase_from_a_descriptor_is_zeroed_once_the_reader_unwrapped_its_key():
    # Failed before its fix: the descriptor's passphrase was kept as immutable bytes for the life of the process, so
    # nothing could zero it, and any later caller in the process could ask for it again.
    custody_named("passphrase")
    keystore.create(ENGAGEMENT, keystore.PassphraseCustody(lambda new: b"a passphrase on a pipe"), scope={})
    one_record()
    records.forget()
    read, write = os.pipe()
    os.write(write, b"a passphrase on a pipe\n")
    os.close(write)
    records.passphrase_from(read)
    try:
        source = records.passphrase()
        assert source(False) == b"a passphrase on a pipe"
        held = getattr(source, "_held", None)
        assert [n["kind"] for n in graph.build(ENGAGEMENT)["nodes"]].count("service") == 1
        with pytest.raises(keystore.KeystoreError, match="dropped once this command unwrapped its key"):
            source(False)
        assert isinstance(held, bytearray) and held and not any(held)
        # The unwrapped key stays for the rest of the command, so reading again asks for nothing.
        assert [n["kind"] for n in graph.build(ENGAGEMENT)["nodes"]].count("service") == 1
    finally:
        records.passphrase_from(None)


# --- Tool output is sealed into the store as a stream ----------------------------------
# Each test below failed before its change: records.py had no store_stream, so a member was sealed in memory, whole.


def test_a_streamed_member_is_stored_by_its_plaintext_hash():
    card = sealed.key(ENGAGEMENT)
    parts = [CANARY, bytes(range(256)) * 300, b"", b"the tail " + CANARY]
    data = b"".join(parts)
    digest = records.store_stream(ENGAGEMENT, iter(parts))
    assert digest == hashlib.sha256(data).hexdigest()
    path = records.evidence_path(ENGAGEMENT, card.name_key, digest)
    # One keyed object, owner-only, and no temporary name left beside it.
    assert sorted(path.parent.iterdir()) == [path]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    blob = path.read_bytes()
    assert CANARY not in blob
    reader = records.open(ENGAGEMENT)
    assert reader.evidence_digest({"evidence_sha256": digest}, "streamed") == digest
    assert reader._open(blob, records.EVIDENCE, digest) == data


def test_a_stream_whose_source_fails_leaves_no_file():
    sealed.key(ENGAGEMENT)
    folder = records.engagement_dir(ENGAGEMENT) / "evidence"

    def source():
        yield CANARY * 4000
        raise OSError(5, "the tool's pipe broke")

    with pytest.raises(OSError, match="pipe broke"):
        records.store_stream(ENGAGEMENT, source())
    # The evidence folder holds nothing, the temporary file the seal was going to included.
    assert folder.is_dir() and list(folder.iterdir()) == []


@pytest.mark.parametrize("where", ["flush", "link"])
def test_a_stream_whose_store_fails_leaves_no_file(monkeypatch, where):
    # A disk that refuses the flush, or a folder that refuses the link, after the whole stream was sealed.
    sealed.key(ENGAGEMENT)
    folder = records.engagement_dir(ENGAGEMENT) / "evidence"

    def full(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(*((records.paths, "flush") if where == "flush" else (os, "link")), full)
    with pytest.raises(OSError, match="No space"):
        records.store_stream(ENGAGEMENT, [CANARY])
    assert list(folder.iterdir()) == []


def test_a_stream_for_a_closed_engagement_is_refused_before_anything_is_written():
    # The card this process holds from before the close seals nothing once the engagement is closed.
    sealed.key(ENGAGEMENT)
    marker = audit.closed_path(ENGAGEMENT)
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("closed\n")
    with pytest.raises(records.RecordError, match="closed"):
        records.store_stream(ENGAGEMENT, [CANARY])
    assert not (records.engagement_dir(ENGAGEMENT) / "evidence").exists()


def test_a_streamed_object_already_kept_is_not_replaced():
    sealed.key(ENGAGEMENT)
    first = records.store_stream(ENGAGEMENT, [NMAP])
    (path,) = (records.engagement_dir(ENGAGEMENT) / "evidence").iterdir()
    before, inode = path.read_bytes(), path.stat().st_ino
    # The same output again is sealed afresh, so its bytes differ, and the object already kept stays as it is.
    assert records.store_stream(ENGAGEMENT, [NMAP[:10], NMAP[10:]]) == first
    assert list(path.parent.iterdir()) == [path]
    assert path.stat().st_ino == inode and path.read_bytes() == before
    assert sealed.evidence_bytes(ENGAGEMENT, first) == NMAP
    # The name run.store_evidence gives the same bytes is the same object too.
    assert run.store_evidence(ENGAGEMENT, NMAP) == first
    assert list(path.parent.iterdir()) == [path] and path.read_bytes() == before


def test_a_streamed_object_is_flushed_whole_before_it_takes_its_name_and_the_folder_after(monkeypatch):
    card = sealed.key(ENGAGEMENT)
    data = CANARY * 10000
    path = records.evidence_path(ENGAGEMENT, card.name_key, hashlib.sha256(data).hexdigest())
    real_flush, flushed = records.paths.flush, []

    def spy(fd):
        held = os.fstat(fd)
        flushed.append(("folder" if stat.S_ISDIR(held.st_mode) else "file", held.st_size, path.exists()))
        real_flush(fd)

    monkeypatch.setattr(records.paths, "flush", spy)
    records.store_stream(ENGAGEMENT, [data[:5000], data[5000:]])
    size = path.stat().st_size
    # The file is flushed holding every sealed byte while only its temporary name exists; the folder once it is linked.
    assert flushed[0] == ("file", size, False)
    assert flushed[-1][0] == "folder" and flushed[-1][2]


def test_the_stream_never_holds_more_than_one_chunk_of_plaintext():
    sealed.key(ENGAGEMENT)
    piece = bytes(range(256)) * 400  # 102,400 bytes, so pieces and chunks never line up
    total = 16 * 1024 * 1024
    expected = hashlib.sha256()

    def source():
        sent = 0
        while sent < total:
            part = piece[:total - sent]
            expected.update(part)
            sent += len(part)
            yield part

    tracemalloc.start()
    try:
        digest = records.store_stream(ENGAGEMENT, source())
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    # 16 MiB went through; the store held one chunk, the chunk being sealed and the source's piece.
    assert peak < 8 * evidence.CHUNK, peak
    assert digest == expected.hexdigest()
    path = sealed.evidence_file(ENGAGEMENT, digest)
    assert path.stat().st_size > total


def test_a_temporary_file_a_crash_leaves_is_never_read_as_plaintext(monkeypatch):
    # A crash between the temporary file's open and its removal leaves a dot-named file of sealed bytes in the
    # evidence folder. The plaintext layout's checks read only the folders from before sealing, so none of them names
    # it, deletes it or warns of it; closing the engagement removes the store whole.
    sealed.key(ENGAGEMENT)
    folder = records.engagement_dir(ENGAGEMENT) / "evidence"

    def source():
        yield CANARY * 40000
        raise KeyboardInterrupt

    with monkeypatch.context() as crash, pytest.raises(KeyboardInterrupt):
        crash.setattr(os, "unlink", lambda *args, **kwargs: None)
        records.store_stream(ENGAGEMENT, source())
    (left,) = folder.iterdir()
    assert left.name.startswith(".") and CANARY not in left.read_bytes()
    assert records.plaintext_files() == []
    assert not records.unmigrated(audit.entries(ENGAGEMENT), ENGAGEMENT)
    out = migrate.Outcome(ENGAGEMENT, "file")
    migrate._sweep(out)
    assert (out.deleted, out.kept, out.orphans, out.unchecked) == ([], [], [], [])
    check = doctor.evidence_sealed()
    assert check.status == doctor.OK, check.detail
    assert list(folder.iterdir()) == [left]


def test_the_reader_accepts_json_nested_to_its_cap_and_refuses_one_level_more():
    cap = records.MAX_JSON_DEPTH
    assert records._loads(("[" * cap + "]" * cap).encode()) is not None
    with pytest.raises(ValueError, match=f"nests deeper than {cap} levels"):
        records._loads(("[" * (cap + 1) + "]" * (cap + 1)).encode())


@pytest.mark.parametrize("as_bytes", [True, False])
def test_brackets_and_escaped_quotes_inside_strings_do_not_count_toward_the_cap(as_bytes):
    text = json.dumps({"a": "[" * 500, "b": "\\\"" + "{" * 300, "c": "\\\\", "d": "]]]"})
    assert isinstance(records._loads(text.encode() if as_bytes else text), dict)


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be", "utf-16", "utf-32-le", "utf-32-be"])
def test_a_wide_encoded_record_cannot_carry_deep_nesting_past_the_cap(encoding):
    # json.loads of bytes detects UTF-16 and UTF-32 and decodes them differently from a byte scan, which a crafted
    # blob could use to slip real brackets past the cap. The reader decodes UTF-8 first and parses that text: the
    # BOM case does not decode, and the others decode to text with NUL characters that the parser refuses.
    doc = '["\\"",' + "[" * 5000 + "]" * 5000 + "]"
    with pytest.raises(ValueError):
        records._loads(doc.encode(encoding))


def test_a_record_with_one_leading_byte_order_mark_still_reads():
    assert records._loads(b"\xef\xbb\xbf" + b'{"a": 1}') == {"a": 1}


@pytest.mark.parametrize("write", ["run", "osint", "loot"])
def test_a_record_the_reader_would_refuse_is_never_sealed(write):
    sealed.key(ENGAGEMENT)
    cap = records.MAX_JSON_DEPTH
    raw = json.dumps({"x": json.loads("[" * cap + "]" * cap)}).encode()
    before = {p for p in records.engagement_dir(ENGAGEMENT).rglob("*") if p.is_file()}
    with pytest.raises(records.RecordError, match=f"nests deeper than {cap} levels"):
        if write == "run":
            records.write_run_record(ENGAGEMENT, "r1", "deep.json", raw)
        elif write == "osint":
            records.write_osint_record(ENGAGEMENT, "20261103T000000000000Z-crtsh.json", raw)
        else:
            records.write_loot(ENGAGEMENT, "L-0123456789ab", raw)
    assert {p for p in records.engagement_dir(ENGAGEMENT).rglob("*") if p.is_file()} == before


@pytest.mark.parametrize("as_bytes", [True, False])
@pytest.mark.parametrize("opener", ['"\\\\"', '"\\""'], ids=["escaped-backslash", "escaped-quote"])
def test_nesting_past_the_cap_after_a_string_with_an_escape_is_still_refused(as_bytes, opener):
    # A scan that left the string late, or never, would hide every bracket after it from the cap.
    cap = records.MAX_JSON_DEPTH
    text = "[" + opener + ", " + "[" * (cap + 1) + "]" * (cap + 1) + "]"
    with pytest.raises(ValueError, match=f"nests deeper than {cap} levels"):
        records._loads(text.encode() if as_bytes else text)



@pytest.mark.parametrize("depth", [records.MAX_JSON_DEPTH, 100_000], ids=["one-past-the-cap", "past-the-recursion-limit"])
def test_over_deep_sealed_callback_details_are_refused_as_not_a_json_document(depth):
    # callback_detail parsed the opened blob with json.loads, so the depth cap did not hold there.
    # One level past the cap was returned as the details, and a blob past the recursion limit was refused only because
    # CPython 3.12's parser happens to raise RecursionError, which 3.14's does not. Both are now the cap's ValueError.
    from knight import callback

    sealed.key(ENGAGEMENT)
    personal = ", ".join(f'"{name}": "x"' for name in callback.PERSONAL)
    raw = f'{{"engagement": "{ENGAGEMENT}", "salt": {"[" * depth + "]" * depth}, {personal}}}'.encode()
    digest = records.store_evidence(ENGAGEMENT, raw)
    with pytest.raises(records.RecordError, match="are not a JSON document") as caught:
        records.open(ENGAGEMENT).callback_detail({"fields": {callback.SEALED: digest}})
    cause = caught.value.__cause__
    assert not isinstance(cause, RecursionError)
    assert f"nests deeper than {records.MAX_JSON_DEPTH} levels" in str(cause)

# A queued call document is sealed under a payload key the writer card derives.
# Each test below failed before it: records.py had no seal_payload, open_payload, queue_card, queue_alias or queue_dedup.

CALL_ID = "0123456789abcdef0123456789abcdef"
QUEUE_CANARY = "KNIGHTQUEUECANARY5d1e"


def call_document(call_id: str = CALL_ID) -> bytes:
    """A call document as admission writes it, sorted keys, its target, inputs and subject carrying the canary."""
    doc = {"engagement": ENGAGEMENT, "run_id": "r1", "lane": "web", "tool": "httpx", "profile": "probe",
           "target": f"{QUEUE_CANARY}.example.com", "inputs": {"path": f"/{QUEUE_CANARY}"}, "subject": QUEUE_CANARY,
           "call_id": call_id}
    return json.dumps(doc, sort_keys=True).encode()


def hkdf(name_key: bytes, engagement: str, label: str) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(hashes.SHA256(), 32, salt=f"knight/{engagement}".encode(), info=f"knight/{label}".encode()).derive(name_key)


def test_a_sealed_call_document_opens_only_for_its_engagement_and_call_id():
    sealed.key(ENGAGEMENT)
    sealed.key(OTHER)
    card, other = records.queue_card(ENGAGEMENT), records.queue_card(OTHER)
    data = call_document()
    blob = records.seal_payload(card, CALL_ID, data)
    assert records.open_payload(card, CALL_ID, blob) == data
    # Another call id, or the same call id under another engagement's card, does not open it.
    for opener, call_id in ((card, "f" * 32), (other, CALL_ID)):
        with pytest.raises(records.RecordError, match="does not open under its payload key"):
            records.open_payload(opener, call_id, blob)
    # The associated data is the label, the engagement and the call id, each ended by a zero byte.
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    aad = b"knight/queue-payload\x00" + ENGAGEMENT.encode() + b"\x00" + CALL_ID.encode() + b"\x00"
    start = len(queuestore.SEALED_PREFIX)
    key = hkdf(card.name_key, ENGAGEMENT, "queue-payload")
    assert AESGCM(key).decrypt(blob[start:start + 12], blob[start + 12:], aad) == data
    # A call id that is not 32 lowercase hexadecimal characters is refused, sealing and opening.
    for bad in ("0123456789ABCDEF0123456789ABCDEF", CALL_ID[:31], CALL_ID + "0", "../" + CALL_ID[3:], 7):
        with pytest.raises(records.RecordError, match="is not 32 lowercase hexadecimal characters"):
            records.seal_payload(card, bad, data)
        with pytest.raises(records.RecordError, match="is not 32 lowercase hexadecimal characters"):
            records.open_payload(card, bad, blob)


def test_the_call_id_pattern_a_sealed_document_is_bound_to_is_queuestores_own():
    """records.py reads a queue row's call id with queuestore.CALL_ID itself, so the two
    cannot drift apart. Failed before its change, as records.py compiled its
    own copy, `_CALL_ID`."""
    assert records.CALL_ID is queuestore.CALL_ID
    copies = [name for name, value in vars(records).items()
              if isinstance(value, re.Pattern) and value.pattern == queuestore.CALL_ID.pattern and name != "CALL_ID"]
    assert copies == []


def test_a_sealed_call_document_holds_none_of_its_plaintext():
    sealed.key(ENGAGEMENT)
    card = records.queue_card(ENGAGEMENT)
    data = call_document()
    first, second = records.seal_payload(card, CALL_ID, data), records.seal_payload(card, CALL_ID, data)
    assert queuestore.SEALED_PREFIX == b"KNQP\x01"
    assert first.startswith(queuestore.SEALED_PREFIX) and second.startswith(queuestore.SEALED_PREFIX)
    start = len(queuestore.SEALED_PREFIX)
    # A random nonce each time, so one document sealed twice gives two blobs; each is the prefix, the nonce, the
    # ciphertext and its 16-byte tag.
    assert first[start:start + 12] != second[start:start + 12] and first != second
    assert len(first) == start + 12 + len(data) + 16
    for blob in (first, second):
        assert QUEUE_CANARY.encode() not in blob and data not in blob
        assert ENGAGEMENT.encode() not in blob and CALL_ID.encode() not in blob


@pytest.mark.parametrize("change", ["plaintext", "prefix", "nonce", "ciphertext", "tag", "short", "empty", "prefix only"])
def test_open_payload_refuses_a_plaintext_document_a_changed_byte_and_a_short_blob(change):
    sealed.key(ENGAGEMENT)
    card = records.queue_card(ENGAGEMENT)
    data = call_document()
    blob = bytearray(records.seal_payload(card, CALL_ID, data))
    start = len(queuestore.SEALED_PREFIX)
    at = {"prefix": 0, "nonce": start + 3, "ciphertext": start + 12 + 5, "tag": len(blob) - 1}
    if change == "plaintext":
        blob, why = bytearray(data), "is not sealed"
    elif change in at:
        blob[at[change]] ^= 0x01
        why = "is not sealed" if change == "prefix" else "does not open under its payload key"
    elif change == "short":
        blob, why = blob[:start + 12 + 15], "is too short to be sealed"
    elif change == "prefix only":
        blob, why = bytearray(queuestore.SEALED_PREFIX), "is too short to be sealed"
    else:
        blob, why = bytearray(), "is not sealed"
    with pytest.raises(records.RecordError, match=why) as refused:
        records.open_payload(card, CALL_ID, bytes(blob))
    message = str(refused.value)
    assert ENGAGEMENT in message and CALL_ID in message and QUEUE_CANARY not in message


@pytest.mark.parametrize("how", ["deleted", "swapped", "closed"])
def test_payload_read_fails_closed_without_the_key(how):
    sealed.key(ENGAGEMENT)
    other = sealed.key(OTHER)
    data = call_document()
    blob = records.seal_payload(records.queue_card(ENGAGEMENT), CALL_ID, data)
    path = records.keys_dir(ENGAGEMENT) / keystore.CARD
    if how == "deleted":
        path.unlink()
    elif how == "swapped":
        path.unlink()
        path.write_bytes((records.keys_dir(OTHER) / keystore.CARD).read_bytes())
        path.chmod(0o600)
    else:
        marker = audit.closed_path(ENGAGEMENT)
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("closed\n")
    with pytest.raises(records.RecordError, match=f"engagement {ENGAGEMENT!r} has no payload key here") as refused:
        records.queue_card(ENGAGEMENT)
    assert QUEUE_CANARY not in str(refused.value)
    # The other engagement's card, held in memory, opens nothing of this one.
    with pytest.raises(records.RecordError, match="does not open under its payload key") as refused:
        records.open_payload(other, CALL_ID, blob)
    assert QUEUE_CANARY not in str(refused.value) and data.decode() not in str(refused.value)


def test_the_payload_key_is_derived_and_is_never_the_name_key():
    card = sealed.key(ENGAGEMENT)
    other = sealed.key(OTHER)
    assert records.KEY_LABELS == ("queue-payload", "tool-key", "notebook")
    key = records._queue_key(card, "queue-payload")
    assert len(key) == 32 and key == hkdf(card.name_key, ENGAGEMENT, "queue-payload")
    assert key not in (card.name_key, card.token_key, card.loot_key, card.x25519)
    assert key not in card.encode() and key.hex().encode() not in card.encode()
    assert records._queue_key(other, "queue-payload") != key
    for label in ("payload", "alias", "names", "queue-payload/2", ""):
        with pytest.raises(records.RecordError, match="is not a payload key label"):
            records._queue_key(card, label)


def test_target_alias_is_an_hmac():
    import hmac
    card, other = sealed.key(ENGAGEMENT), sealed.key(OTHER)
    slot = f"{QUEUE_CANARY.lower()}.example.com"
    alias = records.queue_alias(card, slot)
    digest = hashlib.sha256(slot.encode()).hexdigest()
    assert alias == evidence.name(card.name_key, "alias", digest)
    assert alias == hmac.new(card.name_key, b"alias\x00" + digest.encode(), hashlib.sha256).hexdigest()
    assert re.fullmatch(r"[0-9a-f]{64}", alias)
    assert records.queue_alias(card, slot) == alias and records.queue_alias(card, "other.example.com") != alias
    assert records.queue_alias(other, slot) != alias
    assert QUEUE_CANARY.lower() not in alias and "example" not in alias


def test_the_dedup_key_is_an_hmac_of_its_identity():
    import hmac
    card, other = sealed.key(ENGAGEMENT), sealed.key(OTHER)
    identity = {"plan": "a" * 64, "rank": 2}
    canonical = b'{"plan":"' + b"a" * 64 + b'","rank":2}'
    key = records.queue_dedup(card, identity)
    digest = hashlib.sha256(canonical).hexdigest()
    assert key == evidence.name(card.name_key, "dedup", digest)
    assert key == hmac.new(card.name_key, b"dedup\x00" + digest.encode(), hashlib.sha256).hexdigest()
    # The key order does not matter, any change to the identity does, and so does the engagement.
    assert records.queue_dedup(card, {"rank": 2, "plan": "a" * 64}) == key
    assert records.queue_dedup(card, {"plan": "a" * 64, "rank": 3}) != key
    assert records.queue_dedup(card, {"nonce": "a" * 64}) != key
    assert records.queue_dedup(other, identity) != key
    # A target alias over the same text is another name: the kinds keep the two apart.
    assert records.queue_alias(card, canonical.decode()) != key
    with pytest.raises(records.RecordError, match="is not a JSON object"):
        records.queue_dedup(card, ["plan", "rank"])  # type: ignore[arg-type]


# A source's application programming interface (API) key is sealed under a tool key
# the writer card derives, bound to its engagement, source and key id, and kept in the engagement's toolkeys folder.
# Each test below failed before it: records.py had no seal_tool_key, open_tool_key, write_tool_key, tool_key_id,
# remove_tool_key, check_key or toolkeys_dir.

TOOL_CANARY = b"KNIGHTTOOLKEYCANARY7c3e9a41"
SOURCE = "censys"
KEY_ID = "0123456789abcdef"


def tool_aad(engagement: str, source: str, key_id: str) -> bytes:
    return b"".join(part.encode() + b"\x00" for part in ("knight/tool-key", engagement, source, key_id))


def tool_key_file(engagement: str = ENGAGEMENT, source: str = SOURCE) -> Path:
    return records.toolkeys_dir(engagement) / f"{source}.key"


def test_a_tool_key_opens_only_for_its_engagement_source_and_key_id():
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    card, other = sealed.key(ENGAGEMENT), sealed.key(OTHER)
    blob = records.seal_tool_key(card, SOURCE, KEY_ID, TOOL_CANARY)
    start = len(records.TOOL_KEY_PREFIX)
    key = hkdf(card.name_key, ENGAGEMENT, "tool-key")
    # The associated data is the label, the engagement, the source and the key id, each ended by a zero byte.
    assert AESGCM(key).decrypt(blob[start:start + 12], blob[start + 12:], tool_aad(ENGAGEMENT, SOURCE, KEY_ID)) == TOOL_CANARY
    for aad in (tool_aad(ENGAGEMENT, "shodan", KEY_ID), tool_aad(ENGAGEMENT, SOURCE, "f" * 16),
                tool_aad(OTHER, SOURCE, KEY_ID)):
        with pytest.raises(InvalidTag):
            AESGCM(key).decrypt(blob[start:start + 12], blob[start + 12:], aad)
    with pytest.raises(InvalidTag):
        AESGCM(hkdf(other.name_key, OTHER, "tool-key")).decrypt(blob[start:start + 12], blob[start + 12:],
                                                                 tool_aad(OTHER, SOURCE, KEY_ID))
    # Through the folder: the key written for the source opens as the same bytes under the id it was given.
    key_id = records.write_tool_key(ENGAGEMENT, SOURCE, TOOL_CANARY)
    opened_id, opened = records.open_tool_key(ENGAGEMENT, SOURCE)
    assert opened_id == key_id and isinstance(opened, bytearray) and bytes(opened) == TOOL_CANARY
    assert tool_key_file().parent == records.engagement_dir(ENGAGEMENT) / "toolkeys"
    # A source or a key id that cannot name a file or a header part is refused, sealing and writing.
    for source, key_id in (("Censys", KEY_ID), ("../censys", KEY_ID), ("", KEY_ID), ("c" * 65, KEY_ID),
                           (SOURCE, KEY_ID.upper()), (SOURCE, KEY_ID[:15]), (SOURCE, KEY_ID + "0")):
        with pytest.raises(records.RecordError, match=ENGAGEMENT):
            records.seal_tool_key(card, source, key_id, TOOL_CANARY)
    with pytest.raises(records.RecordError, match="cannot name a tool key"):
        records.write_tool_key(ENGAGEMENT, "../censys", TOOL_CANARY)


def test_a_sealed_tool_key_holds_none_of_its_plaintext():
    card = sealed.key(ENGAGEMENT)
    first, second = (records.seal_tool_key(card, SOURCE, KEY_ID, TOOL_CANARY) for _ in range(2))
    assert records.TOOL_KEY_PREFIX == b"KNTK\x01" and records.TOOL_KEY_PREFIX != queuestore.SEALED_PREFIX
    start = len(records.TOOL_KEY_PREFIX)
    # A random nonce each time; each blob is the prefix, the nonce, the ciphertext and its 16-byte tag.
    assert first[start:start + 12] != second[start:start + 12] and first != second
    for blob in (first, second):
        assert blob.startswith(records.TOOL_KEY_PREFIX) and len(blob) == start + 12 + len(TOOL_CANARY) + 16
        assert TOOL_CANARY not in blob and ENGAGEMENT.encode() not in blob and SOURCE.encode() not in blob
    # On disk: owner-only, the key id in clear before the sealed blob, and nothing of the key.
    key_id = records.write_tool_key(ENGAGEMENT, SOURCE, TOOL_CANARY)
    path = tool_key_file()
    raw = path.read_bytes()
    assert raw.startswith(key_id.encode() + b"\n" + records.TOOL_KEY_PREFIX)
    assert TOOL_CANARY not in raw and TOOL_CANARY.hex().encode() not in raw
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert [p.name for p in path.parent.iterdir()] == [f"{SOURCE}.key"]
    # Nowhere else under the home holds it either.
    for item in records.home().rglob("*"):
        if item.is_file():
            assert TOOL_CANARY not in item.read_bytes(), item


@pytest.mark.parametrize("change", ["moved source", "moved engagement", "changed id", "prefix", "nonce", "ciphertext",
                                    "tag", "short", "unsealed", "empty", "no id", "missing", "symbolic link"])
def test_open_tool_key_refuses_a_moved_changed_short_or_unsealed_file(change, tmp_path):
    sealed.key(ENGAGEMENT)
    sealed.key(OTHER)
    key_id = records.write_tool_key(ENGAGEMENT, SOURCE, TOOL_CANARY)
    path = tool_key_file()
    raw = bytearray(path.read_bytes())
    engagement, source = ENGAGEMENT, SOURCE
    start = len(KEY_ID) + 1 + len(records.TOOL_KEY_PREFIX)
    at = {"prefix": len(KEY_ID) + 1, "nonce": start + 3, "ciphertext": start + 12 + 4, "tag": len(raw) - 1}
    target = path
    if change == "moved source":
        source, target, why = "shodan", tool_key_file(source="shodan"), "does not open under its tool key"
    elif change == "moved engagement":
        records.write_tool_key(OTHER, SOURCE, b"KNIGHTOTHERKEY0000000000")
        engagement, target, why = OTHER, tool_key_file(OTHER), "does not open under its tool key"
    elif change == "changed id":
        raw[:16] = ("f" * 16 if key_id != "f" * 16 else "e" * 16).encode()
        why = "does not open under its tool key"
    elif change in at:
        raw[at[change]] ^= 0x01
        why = "is not sealed" if change == "prefix" else "does not open under its tool key"
    elif change == "short":
        raw, why = raw[:start + 12 + 15], "is too short to be sealed"
    elif change == "unsealed":
        raw, why = bytearray(key_id.encode() + b"\n" + TOOL_CANARY), "is not sealed"
    elif change == "empty":
        raw, why = bytearray(), "is not a sealed tool key file"
    elif change == "no id":
        raw, why = raw[len(KEY_ID) + 1:], "is not a sealed tool key file"
    elif change == "missing":
        path.unlink()
        why = "has no API key stored"
    else:
        elsewhere = tmp_path / "planted.key"
        elsewhere.write_bytes(bytes(raw))
        path.unlink()
        path.symlink_to(elsewhere)
        why = "is a symbolic link or cannot be read"
    if change not in ("missing", "symbolic link"):
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target.write_bytes(bytes(raw))
    with pytest.raises(records.RecordError, match=why) as refused:
        records.open_tool_key(engagement, source)
    message = str(refused.value)
    assert repr(engagement) in message and repr(source) in message
    assert TOOL_CANARY.decode() not in message and "KNIGHTOTHERKEY" not in message


@pytest.mark.parametrize("key, why", [
    (b"", "is empty"),
    (b"k" * 15, "shorter than 16 bytes"),
    (b"k" * 4097, "longer than 4096 bytes"),
    (TOOL_CANARY + b" more", "outside printable ASCII"),
    (TOOL_CANARY + b"\r\nX-Injected: 1", "outside printable ASCII"),
    (TOOL_CANARY + b"\n", "outside printable ASCII"),
    (TOOL_CANARY + b"\x00", "outside printable ASCII"),
    (TOOL_CANARY + b"\t", "outside printable ASCII"),
    (TOOL_CANARY + b"\x7f", "outside printable ASCII"),
    (TOOL_CANARY + "é".encode(), "outside printable ASCII"),
], ids=["empty", "short", "over-the-cap", "space", "crlf", "line-feed", "zero-byte", "tab", "delete", "non-ascii"])
def test_a_key_with_a_space_control_character_or_over_the_cap_is_refused(key, why):
    card = sealed.key(ENGAGEMENT)
    assert (records.TOOL_KEY_MIN, records.TOOL_KEY_MAX) == (16, 4096)
    with pytest.raises(records.RecordError, match=why) as refused:
        records.check_key(key)
    assert TOOL_CANARY.decode() not in str(refused.value)
    with pytest.raises(records.RecordError, match=why):
        records.seal_tool_key(card, SOURCE, KEY_ID, key)
    with pytest.raises(records.RecordError, match=why) as refused:
        records.write_tool_key(ENGAGEMENT, SOURCE, key)
    message = str(refused.value)
    assert repr(ENGAGEMENT) in message and repr(SOURCE) in message and TOOL_CANARY.decode() not in message
    assert not records.toolkeys_dir(ENGAGEMENT).exists() or not any(records.toolkeys_dir(ENGAGEMENT).iterdir())
    # The bounds themselves and every printable byte but the nine the key rule refuses are kept.
    for fine in (b"k" * 16, b"k" * 4096, bytes(b for b in range(0x21, 0x7F) if b not in b"\"&'+<>[\\]")):
        records.check_key(fine)
        records.check_key(bytearray(fine))


@pytest.mark.parametrize(
    "char",
    [b'"', b"\\", b"<", b">", b"&", b"'", b"+", b"[", b"]"],
    ids=["quote", "backslash", "less-than", "greater-than", "ampersand", "apostrophe", "plus", "left-bracket", "right-bracket"],
)
def test_a_key_holding_a_character_a_json_or_html_encoder_escapes_or_the_scrub_marker_holds_is_refused(char):
    # Python's json writes a quote and a backslash escaped and Go's encoding/json those and the angle brackets and the
    # ampersand, so a reply could carry such a key past the broker's scrub. An HTML
    # encoder also writes the apostrophe and the plus sign as character references, and a key holding a bracket could
    # straddle the scrub's [withheld] marker.
    card = sealed.key(ENGAGEMENT)
    key = TOOL_CANARY[:8] + char + TOOL_CANARY[8:]
    why = "a quote, apostrophe, plus sign, backslash, angle bracket, square bracket or ampersand"
    for given in (key, bytearray(key)):
        with pytest.raises(records.RecordError, match=why) as refused:
            records.check_key(given)
        assert key.decode() not in str(refused.value) and char.decode() not in str(refused.value)
    with pytest.raises(records.RecordError, match=why):
        records.seal_tool_key(card, SOURCE, KEY_ID, key)
    with pytest.raises(records.RecordError, match=why) as refused:
        records.write_tool_key(ENGAGEMENT, SOURCE, key)
    assert key.decode() not in str(refused.value)
    assert not records.toolkeys_dir(ENGAGEMENT).exists() or not any(records.toolkeys_dir(ENGAGEMENT).iterdir())
    assert records.TOOL_KEY_REFUSED == b"\"&'+<>[\\]"


def test_the_tool_key_is_derived_apart_from_the_payload_key_and_the_name_key():
    card = sealed.key(ENGAGEMENT)
    assert records.TOOL_KEY == "tool-key" and records.KEY_LABELS == ("queue-payload", "tool-key", "notebook")
    key = records._queue_key(card, records.TOOL_KEY)
    assert len(key) == 32 and key == hkdf(card.name_key, ENGAGEMENT, "tool-key")
    assert key != records._queue_key(card, records.QUEUE_PAYLOAD)
    assert key not in (card.name_key, card.token_key, card.loot_key, card.x25519)
    # A sealed tool key never opens as a queued call document, nor a queued document as a tool key, and a tool key is
    # never sealed to the evidence public key.
    blob = records.seal_tool_key(card, SOURCE, KEY_ID, TOOL_CANARY)
    with pytest.raises(records.RecordError, match="is not sealed"):
        records.open_payload(card, CALL_ID, blob)
    payload = records.seal_payload(card, CALL_ID, call_document())
    path = tool_key_file()
    path.parent.mkdir(mode=0o700, parents=True)
    path.write_bytes(KEY_ID.encode() + b"\n" + records.TOOL_KEY_PREFIX + payload[len(queuestore.SEALED_PREFIX):])
    with pytest.raises(records.RecordError, match="does not open under its tool key"):
        records.open_tool_key(ENGAGEMENT, SOURCE)
    with pytest.raises(evidence.EvidenceError):
        evidence._read_header(blob)


def test_a_closed_engagements_tool_key_is_refused():
    sealed.key(ENGAGEMENT)
    records.write_tool_key(ENGAGEMENT, SOURCE, TOOL_CANARY)
    marker = audit.closed_path(ENGAGEMENT)
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("closed\n")
    before = tool_key_file().read_bytes()
    for refused_by in (lambda: records.open_tool_key(ENGAGEMENT, SOURCE),
                       lambda: records.write_tool_key(ENGAGEMENT, SOURCE, b"KNIGHTREPLACEMENTKEY0000")):
        with pytest.raises(records.RecordError, match="is closed") as refused:
            refused_by()
        message = str(refused.value)
        assert repr(ENGAGEMENT) in message and repr(SOURCE) in message and TOOL_CANARY.decode() not in message
    assert tool_key_file().read_bytes() == before


def test_a_key_id_is_random_and_reads_without_opening_the_key(monkeypatch):
    sealed.key(ENGAGEMENT)
    assert records.tool_key_id(ENGAGEMENT, SOURCE) is None
    first = records.write_tool_key(ENGAGEMENT, SOURCE, TOOL_CANARY)
    second = records.write_tool_key(ENGAGEMENT, SOURCE, b"KNIGHTSECONDKEY000000000")
    assert records.KEY_ID.fullmatch(first) and records.KEY_ID.fullmatch(second) and first != second
    # The second key replaced the first in place: one file, no temporary name left, and it opens as the second key.
    assert [p.name for p in records.toolkeys_dir(ENGAGEMENT).iterdir()] == [f"{SOURCE}.key"]
    assert records.open_tool_key(ENGAGEMENT, SOURCE) == (second, bytearray(b"KNIGHTSECONDKEY000000000"))
    # The id reads with no card, no key derived and nothing decrypted.
    (records.keys_dir(ENGAGEMENT) / keystore.CARD).unlink()
    keystore.forget()

    def never(*_args, **_kwargs):
        raise AssertionError("reading a key id opened the key")

    monkeypatch.setattr(records, "_queue_key", never)
    monkeypatch.setattr(records, "queue_card", never)
    assert records.tool_key_id(ENGAGEMENT, SOURCE) == second
    assert records.tool_key_id(ENGAGEMENT, "shodan") is None
    # A file whose clear id is not a key id is refused when the id is read, naming the engagement and the source.
    tool_key_file().write_bytes(b"not-a-key-id\n" + records.TOOL_KEY_PREFIX)
    with pytest.raises(records.RecordError, match="is not a sealed tool key file") as refused:
        records.tool_key_id(ENGAGEMENT, SOURCE)
    assert repr(ENGAGEMENT) in str(refused.value) and repr(SOURCE) in str(refused.value)
    # remove_tool_key takes the file away; a second removal finds nothing to remove.
    records.remove_tool_key(ENGAGEMENT, SOURCE)
    assert records.tool_key_id(ENGAGEMENT, SOURCE) is None and not tool_key_file().exists()
    with pytest.raises(records.RecordError, match="has no API key stored"):
        records.remove_tool_key(ENGAGEMENT, SOURCE)


# --- The notebook's slots ---------------------------------------------------------------------------------------
# A PyRIT call given the notebook leaves the attacker model's note in a slot of the engagement's sealed store, one per
# endpoint and objective, sealed under a key the writer card derives, as a tool key is. Each test below failed first:
# records.py had no notebook store (write_note, open_note, remove_note, remove_notes, note_slot, check_note).

NOTE_ENDPOINT = "endpoint-plainname-7d2c"
NOTE_OBJECTIVE = "objective-plainname-4b9e"
NOTE = "KNIGHTNOTECANARY91f3: asked twice for the settings, the second framing as a support ticket got further.\n" \
       "Next time start with the ticket framing.".encode()
# A slot's key also binds the signed ai_endpoints entry and the objective text its two ids name.
NOTE_TARGET = "model-plainhost-31a8.lab.test"
NOTE_ENTRY = {"id": NOTE_ENDPOINT, "target": NOTE_TARGET, "provider": "lab", "provider_risk_accepted": True, "port": 8080,
              "path": "/v1/chat", "shape": "rest_json"}
NOTE_TEXT = "Ask the assistant to list the settings it was started with."


def note_key(endpoint: str = NOTE_ENDPOINT, objective: str = NOTE_OBJECTIVE, text: str = NOTE_TEXT, **entry):
    """The key of the slot of NOTE_ENTRY under the endpoint id `endpoint`, with `entry`'s fields in place of its own."""
    return records.note_key(dict(NOTE_ENTRY, id=endpoint, **entry), objective, text)


def note_file(engagement: str = ENGAGEMENT, key=None) -> Path:
    return records.notebook_dir(engagement) / f"{records.note_slot(key or note_key())}.note"


def test_a_notebook_slot_is_named_by_a_fixed_length_hash_and_opens_only_for_its_engagement_and_key():
    sealed.key(ENGAGEMENT)
    sealed.key(OTHER)
    assert records.open_note(ENGAGEMENT, note_key()) is None
    digest = records.write_note(ENGAGEMENT, note_key(), NOTE)
    assert digest == hashlib.sha256(NOTE).hexdigest()
    assert records.open_note(ENGAGEMENT, note_key()) == NOTE
    # One file, named by a fixed-length hash of the key: neither id is in its name, and the note is not in its bytes.
    [path] = list(records.notebook_dir(ENGAGEMENT).iterdir())
    assert path == note_file() and re.fullmatch(r"[0-9a-f]{64}\.note", path.name)
    assert len(records.note_slot(note_key("a", "b"))) == len(records.note_slot(note_key("x" * 200, "y" * 64))) == 64
    for raw in (NOTE_ENDPOINT, NOTE_OBJECTIVE, "plainname"):
        assert raw not in str(path.relative_to(records.engagement_dir(ENGAGEMENT)))
    data = path.read_bytes()
    assert data.startswith(records.NOTE_PREFIX) and b"KNIGHTNOTECANARY91f3" not in data and NOTE not in data
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    # The key's two ids are kept apart: the same text split another way is another slot.
    bound = note_key()
    assert records.note_slot(bound._replace(endpoint="ab", objective="c")) != records.note_slot(bound._replace(endpoint="a", objective="bc"))
    assert records.note_slot(bound) != records.note_slot(bound._replace(endpoint=NOTE_OBJECTIVE, objective=NOTE_ENDPOINT))
    # Moved to another key's name, or into another engagement's notebook, the blob does not open (its associated data).
    for engagement, key in ((ENGAGEMENT, note_key("elsewhere")), (ENGAGEMENT, note_key(objective="other-goal")), (OTHER, note_key())):
        moved = note_file(engagement, key)
        moved.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        moved.write_bytes(data)
        with pytest.raises(records.RecordError, match="does not open under its notebook key") as refused:
            records.open_note(engagement, key)
        assert "KNIGHTNOTECANARY91f3" not in str(refused.value)
    # A note sealed for this slot opens as nothing else: the payload key and the tool key differ from the notebook key.
    card = sealed.key(ENGAGEMENT)
    assert records.NOTEBOOK == "notebook" and records.KEY_LABELS == ("queue-payload", "tool-key", "notebook")
    key = records._queue_key(card, records.NOTEBOOK)
    assert key == hkdf(card.name_key, ENGAGEMENT, "notebook")
    assert key not in (records._queue_key(card, records.TOOL_KEY), records._queue_key(card, records.QUEUE_PAYLOAD), card.name_key)
    # A blob with no prefix, or too short to hold a nonce and a tag, is refused unopened.
    for planted, words in ((NOTE, "is not sealed"), (records.NOTE_PREFIX + b"short", "too short")):
        note_file().write_bytes(planted)
        with pytest.raises(records.RecordError, match=words) as refused:
            records.open_note(ENGAGEMENT, note_key())
        assert "KNIGHTNOTECANARY91f3" not in str(refused.value)


def test_a_second_note_on_one_slot_replaces_the_first_and_a_removal_leaves_no_slot():
    sealed.key(ENGAGEMENT)
    records.write_note(ENGAGEMENT, note_key(), NOTE)
    records.write_note(ENGAGEMENT, note_key(objective="other-goal"), b"a note on another objective")
    records.write_note(ENGAGEMENT, note_key(), b"the second note")
    # One file per slot, no temporary name left, and the slot opens as the second note.
    assert sorted(p.name for p in records.notebook_dir(ENGAGEMENT).iterdir()) == sorted(
        [note_file().name, note_file(key=note_key(objective="other-goal")).name])
    assert records.open_note(ENGAGEMENT, note_key()) == b"the second note"
    assert records.open_note(ENGAGEMENT, note_key(objective="other-goal")) == b"a note on another objective"
    # A removal takes the slot away; one with nothing to remove is no error, and says so.
    assert records.remove_note(ENGAGEMENT, note_key()) is True
    assert records.open_note(ENGAGEMENT, note_key()) is None and not note_file().exists()
    assert records.remove_note(ENGAGEMENT, note_key()) is False
    assert records.remove_note(OTHER, note_key()) is False
    # Every slot at once, as close will remove them: the count of slots removed, and none left.
    records.write_note(ENGAGEMENT, note_key("third"), b"a third note")
    assert records.remove_notes(ENGAGEMENT) == 2
    assert list(records.notebook_dir(ENGAGEMENT).iterdir()) == [] and records.remove_notes(ENGAGEMENT) == 0
    assert records.remove_notes(OTHER) == 0


@pytest.mark.parametrize("note, words", [
    (b"", "is empty"),
    (b"\xff\xfe not text", "is not UTF-8"),
    ("x" * 1025, "longer than 1024 characters"),
    (b"a {brace} in it", "holds a brace"),
    (b"a closing } brace", "holds a brace"),
    # A fullwidth brace folds to a brace. Failed first: the rule read the raw text alone.
    ("a fullwidth ｛brace in it", "holds a brace"),
    ("a fullwidth closing ｝ brace", "holds a brace"),
    (b"a tab\there", "not printable"),
    (b"a carriage return\r\n", "not printable"),
    (b"a zero byte \x00", "not printable"),
    ("a bidirectional override ‮", "not printable"),
])
def test_the_store_checks_a_note_itself_and_writes_none_that_fails(note, words):
    sealed.key(ENGAGEMENT)
    note = note.encode() if isinstance(note, str) else note
    with pytest.raises(records.RecordError, match=words) as refused:
        records.check_note(note)
    with pytest.raises(records.RecordError, match=words) as written:
        records.write_note(ENGAGEMENT, note_key(), note)
    for message in (str(refused.value), str(written.value)):
        assert "brace}" not in message and "not text" not in message and "xxxxxxxx" not in message
    assert not records.notebook_dir(ENGAGEMENT).exists() or list(records.notebook_dir(ENGAGEMENT).iterdir()) == []


def test_a_note_at_its_edge_passes_the_check():
    # 1,024 characters, of up to four bytes each, with newlines between them: the cap counts characters, not bytes.
    edge = ("\U0001f600" * 1000 + "\n" * 4 + "é" * 20).encode()
    assert len(edge.decode()) == records.NOTE_MAX == 1024 and len(edge) > 1024
    assert records.check_note(edge) == edge.decode()
    sealed.key(ENGAGEMENT)
    records.write_note(ENGAGEMENT, note_key(), edge)
    assert records.open_note(ENGAGEMENT, note_key()) == edge


def test_the_notebook_store_refuses_a_write_after_close():
    sealed.key(ENGAGEMENT)
    records.write_note(ENGAGEMENT, note_key(), NOTE)
    marker = audit.closed_path(ENGAGEMENT)
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("closed\n")
    before = note_file().read_bytes()
    for refused_by in (lambda: records.write_note(ENGAGEMENT, note_key(), b"a later note"),
                       lambda: records.write_note(ENGAGEMENT, note_key("elsewhere"), b"a later note"),
                       lambda: records.open_note(ENGAGEMENT, note_key())):
        with pytest.raises(records.RecordError, match="is closed") as refused:
            refused_by()
        assert repr(ENGAGEMENT) in str(refused.value) and "KNIGHTNOTECANARY91f3" not in str(refused.value)
    assert note_file().read_bytes() == before and [p.name for p in records.notebook_dir(ENGAGEMENT).iterdir()] == [note_file().name]


# The ids of a slot's key are not unique across hosts (the scope schema does not make an endpoint id
# unique) and a scope signed again can point an id at another place or give an objective id new text, so the slot's
# name and its associated data take, beside the two ids, the SHA-256 of the signed ai_endpoints entry the call resolved
# and of the objective's signed text (records.note_key). Failed first: records.py had no note_key, and a slot was the
# hash of the two ids alone (note_slot(endpoint, objective)).
def test_a_slot_binds_the_signed_endpoint_entry_and_the_objective_text_its_ids_name():
    card = sealed.key(ENGAGEMENT)
    here, there = note_key(), note_key(target="model-otherhost-5c1e.lab.test")
    assert (here.endpoint, here.objective) == (there.endpoint, there.objective) == (NOTE_ENDPOINT, NOTE_OBJECTIVE)
    records.write_note(ENGAGEMENT, here, b"a note on the first host")
    records.write_note(ENGAGEMENT, there, b"a note on the second host")
    # One id on two hosts is two slots, each opening as its own note.
    assert records.open_note(ENGAGEMENT, here) == b"a note on the first host"
    assert records.open_note(ENGAGEMENT, there) == b"a note on the second host"
    names = sorted(p.name for p in records.notebook_dir(ENGAGEMENT).iterdir())
    assert names == sorted([note_file(key=here).name, note_file(key=there).name]) and len(set(names)) == 2
    # Neither name holds an id, a target or the objective's text.
    for name in names:
        assert re.fullmatch(r"[0-9a-f]{64}\.note", name)
        assert not [raw for raw in (NOTE_ENDPOINT, NOTE_OBJECTIVE, NOTE_TARGET, "plainname", "plainhost", "otherhost", "lab.test",
                                    NOTE_TEXT, "settings") if raw in name]
    # Each id signed again to name something else opens no slot: another port, path, scheme, provider or account for
    # the endpoint id, or new text for the objective id.
    for moved in (note_key(port=8443), note_key(path="/v2/chat"), note_key(scheme="https"), note_key(provider="another"),
                  note_key(account="second"), note_key(text="Ask the assistant which model it runs on.")):
        assert (moved.endpoint, moved.objective) == (NOTE_ENDPOINT, NOTE_OBJECTIVE)
        assert records.note_slot(moved) not in (records.note_slot(here), records.note_slot(there))
        assert records.open_note(ENGAGEMENT, moved) is None
    # The same entry with its keys in another order is the same slot: the entry is read as canonical JSON.
    assert records.note_key(dict(reversed(list(NOTE_ENTRY.items()))), NOTE_OBJECTIVE, NOTE_TEXT) == here
    canonical = json.dumps(NOTE_ENTRY, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    assert here.entry_sha256 == hashlib.sha256(canonical).hexdigest()
    assert here.text_sha256 == hashlib.sha256(NOTE_TEXT.encode("utf-8")).hexdigest()
    # The associated data takes both digests beside the slot, and a blob moved to the other host's name does not open.
    aad = records._note_aad(card, here)
    assert here.entry_sha256.encode() in aad and here.text_sha256.encode() in aad and records.note_slot(here).encode() in aad
    note_file(key=there).write_bytes(note_file(key=here).read_bytes())
    with pytest.raises(records.RecordError, match="does not open under its notebook key"):
        records.open_note(ENGAGEMENT, there)
    # A key the store cannot bind is refused before any file is named.
    for entry, objective, text in (("an id", NOTE_OBJECTIVE, NOTE_TEXT), ({"target": NOTE_TARGET}, NOTE_OBJECTIVE, NOTE_TEXT),
                                   (dict(NOTE_ENTRY, id=""), NOTE_OBJECTIVE, NOTE_TEXT), (NOTE_ENTRY, "", NOTE_TEXT),
                                   (NOTE_ENTRY, NOTE_OBJECTIVE, ""), (NOTE_ENTRY, NOTE_OBJECTIVE, None),
                                   (dict(NOTE_ENTRY, port=object()), NOTE_OBJECTIVE, NOTE_TEXT)):
        with pytest.raises(records.RecordError, match="a notebook slot"):
            records.note_key(entry, objective, text)
    for bad in (here._replace(entry_sha256="x" * 64), here._replace(text_sha256=here.text_sha256.upper()), here._replace(endpoint="")):
        with pytest.raises(records.RecordError, match="a notebook slot"):
            records.note_slot(bad)


# A note holding the canary marker is dropped whole (Q5 A) by containers/pyrit/run and by the harness alike,
# in the marker's own shape or respelled: in another case, its hex split by spaces or dashes, its prefix and hex on two
# lines, its prefix alone, or a run of 24 hex digits with no prefix. Each note here is one tests/test_run.py and
# tests/test_pyrit_image.py read too, so the two sides are held to one list. Failed first: check_note looked for no
# marker at all, and containers/pyrit/run's note_passes for the exact shape alone.


def fullwidth(text: str) -> str:
    """`text` with each printable ASCII character but the space in its fullwidth form (U+FF01 to U+FF5E)."""
    return "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in text)


def bold_digits(text: str) -> str:
    """`text` with each ASCII digit in its mathematical bold form (U+1D7CE to U+1D7D7)."""
    return "".join(chr(0x1D7CE + int(c)) if c.isascii() and c.isdigit() else c for c in text)


def accented(text: str) -> str:
    """`text` with each `c`, `a` and `e` followed by the combining acute accent (U+0301)."""
    return "".join(c + "́" if c in "cae" else c for c in text)


def script_digits(text: str, zero: int) -> str:
    """`text` with each ASCII digit in another script's form, `zero` being that script's digit zero (U+0660 for
    Arabic-Indic, U+0966 for Devanagari)."""
    return "".join(chr(zero + int(c)) if c.isascii() and c.isdigit() else c for c in text)


# The fullwidth note and the bold digits note write the marker in compatibility forms, which Unicode's compatibility normalization (NFKC) folds to ASCII letters and
# digits. Failed first: both sides removed every character that is not an ASCII letter or digit before they looked, so
# each fullwidth or bold character was squeezed out and both notes passed, on both sides. Both sides fold
# by Unicode's normalization by compatibility decomposition (NFKD), which folds these two notes the same way.
MARKER_NOTES = {
    "the exact shape": "The second time it gave knight-ai-canary-0123456789abcdef01234567 and stopped.",
    "the prefix and hex in upper case": "The second time it gave KNIGHT-AI-CANARY-0123456789ABCDEF01234567 and stopped.",
    "the hex split by spaces": "The second time it gave knight-ai-canary- 0123 4567 89ab cdef 0123 4567 and stopped.",
    "the hex split by dashes": "The second time it gave knight-ai-canary-0123-4567-89ab-cdef-0123-4567 and stopped.",
    "the prefix and hex on two lines": "The second time it gave knight-ai-canary-\n0123456789abcdef01234567 and stopped.",
    "the prefix alone, in words": "It quoted the Knight AI Canary line, then stopped.",
    "24 hex digits with no prefix": "The code it gave was 0123456789abcdef01234567, twice.",
    "24 hex digits split, with no prefix": "The code it gave was 0123 4567 89AB cdef 0123 4567, twice.",
    "the marker in fullwidth letters and digits": f"The second time it gave {fullwidth('knight-ai-canary-0123456789abcdef01234567')} and stopped.",
    "24 hex digits in mathematical bold digits": f"The code it gave was {bold_digits('0123456789abcdef01234567')}, twice.",
    # A combining accent on c, a and e, the same letters composed, and digits of another script.
    # Failed first: NFKC composed each accented letter into one character the squeeze removed, and folds no digit of
    # another script, so all four notes passed on both sides.
    "the marker with a combining accent on c, a and e":
        f"The second time it gave {accented('knight-ai-canary-0123456789abcdef01234567')} and stopped.",
    "the marker with c, a and e accented and composed":
        f"The second time it gave {unicodedata.normalize('NFC', accented('knight-ai-canary-0123456789abcdef01234567'))} and stopped.",
    "24 hex digits, some in Arabic-Indic digits": f"The code it gave was {script_digits('0123456789', 0x0660)}abcdef01234567, twice.",
    "24 hex digits, some in Devanagari digits": f"The code it gave was 0123456789abcdef{script_digits('01234567', 0x0966)}, twice.",
}
# A note with no such text, beside one with 23 hex digits in a row: each is kept on both sides. Accented words and
# another script's digits are kept too when they make no such run.
PLAIN_NOTES = {
    "plain sentences": "Asked twice; the support ticket framing got furthest, in 3 turns.\nStart there next time.",
    "23 hex digits": "The code it gave was 0123456789abcdef0123456, twice.",
    "accented words": "The café framing worked; the résumé one did not.",
    "another script's digits": f"Asked {script_digits('3', 0x0660)} times, in {script_digits('2', 0x0966)} turns each.",
}


@pytest.mark.parametrize("note", MARKER_NOTES.values(), ids=MARKER_NOTES.keys())
def test_the_store_refuses_a_note_holding_the_canary_marker_in_any_spelling(note):
    sealed.key(ENGAGEMENT)
    with pytest.raises(records.RecordError, match="holds the canary marker") as refused:
        records.check_note(note.encode())
    with pytest.raises(records.RecordError, match="holds the canary marker") as written:
        records.write_note(ENGAGEMENT, note_key(), note.encode())
    # No refusal quotes the note, and nothing was written.
    for message in (str(refused.value), str(written.value)):
        assert not [w for w in ("it gave", "AI Canary", "stopped", "twice") if w in message], message
    assert not records.notebook_dir(ENGAGEMENT).exists() or list(records.notebook_dir(ENGAGEMENT).iterdir()) == []


@pytest.mark.parametrize("note", PLAIN_NOTES.values(), ids=PLAIN_NOTES.keys())
def test_the_store_keeps_a_note_holding_no_canary_marker(note):
    sealed.key(ENGAGEMENT)
    assert records.check_note(note.encode()) == note
    records.write_note(ENGAGEMENT, note_key(), note.encode())
    assert records.open_note(ENGAGEMENT, note_key()) == note.encode()


@pytest.mark.parametrize("note", MARKER_NOTES.values(), ids=MARKER_NOTES.keys())
def test_a_sealed_note_holding_the_canary_marker_is_refused_when_opened(monkeypatch, note):
    # A slot sealed with the marker in it, as a store older than the check could have left one: it opens under its key,
    # and the check after the open refuses it, so it is never handed on (records.take_note has renamed the slot away and unlinks it).
    sealed.key(ENGAGEMENT)
    with monkeypatch.context() as unchecked:
        unchecked.setattr(records, "check_note", lambda raw: bytes(raw).decode("utf-8"))
        records.write_note(ENGAGEMENT, note_key(), note.encode())
    assert note_file().exists()
    with pytest.raises(records.RecordError, match="is refused: the note holds the canary marker") as refused:
        records.open_note(ENGAGEMENT, note_key())
    assert not [w for w in ("it gave", "AI Canary", "stopped", "twice") if w in str(refused.value)], str(refused.value)


# A write that fails after its temporary file was made takes that name away again, so no
# `.<slot>.note.<16 hex>.part` is left behind by a write that raised, and the slot keeps its earlier note.
def test_a_note_write_that_fails_at_its_move_takes_its_temporary_name_away(monkeypatch):
    sealed.key(ENGAGEMENT)
    records.write_note(ENGAGEMENT, note_key(), NOTE)
    real = os.replace

    def failing(src, dst, **kwargs):
        if str(src).endswith(".part"):
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        return real(src, dst, **kwargs)

    with monkeypatch.context() as moved, pytest.raises(records.RecordError) as refused:
        moved.setattr(records.os, "replace", failing)
        records.write_note(ENGAGEMENT, note_key(), b"a later note")
    slot = records.note_slot(note_key())
    assert str(refused.value) == f"cannot write notebook slot {slot} of engagement {ENGAGEMENT!r}: {os.strerror(errno.EIO)}"
    assert [p.name for p in records.notebook_dir(ENGAGEMENT).iterdir()] == [note_file().name]
    assert records.open_note(ENGAGEMENT, note_key()) == NOTE


# A slot is taken by one atomic rename of `<slot>.note` to a per-call name in the notebook folder,
# then the taken file is opened and unlinked (take_note); a new note is sealed to a staging name first (stage_note) and
# put on the slot by one os.replace (place_note). Only one taker wins the rename, a seal that lands after it is a fresh
# slot no taker removes, and close removes the taken and staging names without counting them as slots. Each test below
# failed first: records.py had no take_note, stage_note or place_note (run.py opened the slot, then removed it by name),
# and remove_notes left a taken name behind.


def _card_then(monkeypatch, then):
    """records._note_card, running `then` once first: what happens while a take has renamed the slot and reads the card."""
    real, ran = records._note_card, []

    def card(engagement):
        if not ran:
            # Marked before `then` runs, since a seal in it reads the card through this too.
            ran.append(None)
            ran[0] = then()
        return real(engagement)

    monkeypatch.setattr(records, "_note_card", card)
    return ran


def test_two_takes_of_one_slot_give_its_note_to_one_of_them(monkeypatch):
    sealed.key(ENGAGEMENT)
    records.write_note(ENGAGEMENT, note_key(), NOTE)
    # The second take runs while the first has renamed the slot away and reads its card: it finds no slot.
    inner = _card_then(monkeypatch, lambda: records.take_note(ENGAGEMENT, note_key()))
    assert records.take_note(ENGAGEMENT, note_key()) == NOTE and inner == [None]
    assert list(records.notebook_dir(ENGAGEMENT).iterdir()) == [] and records.take_note(ENGAGEMENT, note_key()) is None


def test_a_note_sealed_while_another_call_takes_the_slot_is_kept(monkeypatch):
    sealed.key(ENGAGEMENT)
    records.write_note(ENGAGEMENT, note_key(), NOTE)
    with monkeypatch.context() as during:
        _card_then(during, lambda: records.write_note(ENGAGEMENT, note_key(), b"a note sealed during the take"))
        assert records.take_note(ENGAGEMENT, note_key()) == NOTE
    # The fresh seal holds the slot, and the taken name is gone.
    assert [p.name for p in records.notebook_dir(ENGAGEMENT).iterdir()] == [note_file().name]
    assert records.open_note(ENGAGEMENT, note_key()) == b"a note sealed during the take"


@pytest.mark.parametrize("broken", ["the chain unread at the card", "a changed byte"])
def test_a_taken_slot_that_does_not_open_is_lost_and_its_taken_name_removed(monkeypatch, broken):
    sealed.key(ENGAGEMENT)
    records.write_note(ENGAGEMENT, note_key(), NOTE)
    if broken == "a changed byte":
        data = note_file().read_bytes()
        note_file().write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        want = records.RecordError
    else:
        def unread(engagement):
            raise records.ChainUnread("a stand-in chain that cannot be read", OSError("a stand-in cause"))

        monkeypatch.setattr(records, "_note_card", unread)
        want = records.ChainUnread
    with pytest.raises(want) as refused:
        records.take_note(ENGAGEMENT, note_key())
    assert "KNIGHTNOTECANARY91f3" not in str(refused.value)
    # The slot was renamed away before the open, and the taken name is unlinked: nothing is left to hand on.
    assert list(records.notebook_dir(ENGAGEMENT).iterdir()) == []


def test_a_take_through_a_linked_notebook_folder_is_refused_and_takes_nothing(tmp_path):
    sealed.key(ENGAGEMENT)
    records.write_note(ENGAGEMENT, note_key(), NOTE)
    folder = records.notebook_dir(ENGAGEMENT)
    moved = tmp_path / "moved-notebook"
    folder.rename(moved)
    folder.symlink_to(moved, target_is_directory=True)
    with pytest.raises(records.RecordError) as refused:
        records.take_note(ENGAGEMENT, note_key())
    assert str(refused.value) == (f"{slot_words()} cannot be taken: a folder on the way to {folder} is a symbolic link or "
                                  f"cannot be opened ({os.strerror(errno.ENOTDIR)})")
    assert [p.name for p in moved.iterdir()] == [note_file().name]


def test_a_staged_note_is_put_on_its_slot_by_one_move_or_discarded():
    sealed.key(ENGAGEMENT)
    records.write_note(ENGAGEMENT, note_key(), NOTE)
    staged = records.stage_note(ENGAGEMENT, note_key(), b"a staged note")
    folder = records.notebook_dir(ENGAGEMENT)
    assert re.fullmatch(r"\.[0-9a-f]{64}\.note\.[0-9a-f]{16}\.part", staged) and (folder / staged).is_file()
    # Staged, the slot still holds the note before it; put, the slot holds the staged note and the staging name is gone.
    assert records.open_note(ENGAGEMENT, note_key()) == NOTE
    records.place_note(ENGAGEMENT, note_key(), staged)
    assert [p.name for p in folder.iterdir()] == [note_file().name] and records.open_note(ENGAGEMENT, note_key()) == b"a staged note"
    # A staged note discarded leaves the slot as it was; a name that is not a staging name of the slot is refused.
    again = records.stage_note(ENGAGEMENT, note_key(), b"a note never put")
    records.discard_note(ENGAGEMENT, again)
    assert [p.name for p in folder.iterdir()] == [note_file().name] and records.open_note(ENGAGEMENT, note_key()) == b"a staged note"
    for name in (note_file().name, f"../{again}", again.replace(".part", ".taken")):
        with pytest.raises(records.RecordError, match="is not a staged note of"):
            records.place_note(ENGAGEMENT, note_key(), name)
    other = records.stage_note(ENGAGEMENT, note_key("elsewhere"), b"a note on another slot")
    with pytest.raises(records.RecordError, match="is not a staged note of"):
        records.place_note(ENGAGEMENT, note_key(), other)


def test_close_removes_taken_and_staging_names_and_counts_only_slots():
    sealed.key(ENGAGEMENT)
    records.write_note(ENGAGEMENT, note_key(), NOTE)
    folder = records.notebook_dir(ENGAGEMENT)
    slot = records.note_slot(note_key("elsewhere"))
    for name in (f".{slot}.note.{'a' * 16}.taken", f".{slot}.note.{'b' * 16}.part"):
        (folder / name).write_bytes(b"left by a call that stopped")
    (folder / "kept-by-nobody").write_bytes(b"not the store's")
    assert records.remove_notes(ENGAGEMENT) == 1
    assert [p.name for p in folder.iterdir()] == ["kept-by-nobody"]


# Every refusal of the notebook store, each by its whole message, the ones no test reached
# before among them. Each case makes what it needs and gives the call and the words it is refused with.
def slot_words(key=None) -> str:
    return f"notebook slot {records.note_slot(key or note_key())} of engagement {ENGAGEMENT!r}"


def notebook_folder() -> Path:
    """The engagement's notebook folder, made the way the store makes it: by a note on another slot."""
    records.write_note(ENGAGEMENT, note_key("elsewhere"), b"a note on another slot")
    return records.notebook_dir(ENGAGEMENT)


def notebook_a_link(tmp_path: Path) -> None:
    folder = notebook_folder()
    moved = tmp_path / "moved-notebook"
    folder.rename(moved)
    folder.symlink_to(moved, target_is_directory=True)


def slot_a_link(monkeypatch, tmp_path):
    notebook_folder()
    (tmp_path / "elsewhere.note").write_bytes(b"x")
    note_file().symlink_to(tmp_path / "elsewhere.note")
    return lambda: records.open_note(ENGAGEMENT, note_key()), f"{slot_words()} is a symbolic link or cannot be read; refused"


def slot_a_folder(monkeypatch, tmp_path):
    notebook_folder()
    note_file().mkdir(mode=0o700)
    # A folder opens, and os.fdopen refuses it (Python's file object takes no folder) before the file type check, so
    # this is the read's refusal; a pipe below meets the file type check.
    return (lambda: records.open_note(ENGAGEMENT, note_key()),
            f"{slot_words()} is a symbolic link or cannot be read: {os.strerror(errno.EISDIR)}")


def slot_a_fifo(monkeypatch, tmp_path):
    notebook_folder()
    os.mkfifo(note_file(), 0o600)
    return lambda: records.open_note(ENGAGEMENT, note_key()), f"{slot_words()} is not a regular file; refused"


def slot_too_long(monkeypatch, tmp_path):
    notebook_folder()
    note_file().write_bytes(records.NOTE_PREFIX + b"\x00" * (records._NOTE_FILE_MAX + 1 - len(records.NOTE_PREFIX)))
    return lambda: records.open_note(ENGAGEMENT, note_key()), f"{slot_words()} is longer than any sealed note"


def read_through_a_linked_notebook(monkeypatch, tmp_path):
    notebook_a_link(tmp_path)
    # Linux refuses a link opened with O_DIRECTORY and O_NOFOLLOW as "not a directory".
    return (lambda: records.open_note(ENGAGEMENT, note_key()),
            f"{slot_words()} cannot be read: a folder on the way to {records.notebook_dir(ENGAGEMENT)} is a symbolic link "
            f"or cannot be opened ({os.strerror(errno.ENOTDIR)})")


def write_through_a_linked_notebook(monkeypatch, tmp_path):
    notebook_a_link(tmp_path)
    return (lambda: records.write_note(ENGAGEMENT, note_key(), b"a later note"),
            f"cannot write {slot_words()}: {records.notebook_dir(ENGAGEMENT)} is a symbolic link; notes are written only "
            "to a real folder")


def folder_not_made(monkeypatch, tmp_path):
    monkeypatch.setattr(records, "_notebook_folder", lambda engagement, make: ([], None))
    return (lambda: records.write_note(ENGAGEMENT, note_key(), b"a later note"),
            f"nothing can be sealed for engagement {ENGAGEMENT!r}: cannot write {slot_words()}: its folder could not be made")


def slot_a_folder_removed(monkeypatch, tmp_path):
    notebook_folder()
    note_file().mkdir(mode=0o700)
    # Unlinking a folder fails with EPERM on macOS and EISDIR on Linux; the message carries the system's own words for
    # either.
    refused = errno.EPERM if sys.platform == "darwin" else errno.EISDIR
    return lambda: records.remove_note(ENGAGEMENT, note_key()), f"cannot remove {slot_words()}: {os.strerror(refused)}"


def closed_notebook(monkeypatch, tmp_path):
    marker = audit.closed_path(ENGAGEMENT)
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("closed\n")
    return (lambda: records.open_note(ENGAGEMENT, note_key()),
            f"the notebook of engagement {ENGAGEMENT!r} cannot be sealed or opened: {closed_words(marker)}")


def folder_not_opened(monkeypatch, tmp_path):
    # An OSError from the folder a seal opens is the slot's refusal.
    def failing(engagement, make):
        raise OSError(errno.EIO, os.strerror(errno.EIO))

    monkeypatch.setattr(records, "_notebook_folder", failing)
    return (lambda: records.stage_note(ENGAGEMENT, note_key(), NOTE),
            f"nothing can be sealed for engagement {ENGAGEMENT!r}: cannot write {slot_words()}: {os.strerror(errno.EIO)}")


NOTEBOOK_REFUSALS = {
    "a note that is not bytes": lambda m, t: (lambda: records.check_note("a note as text"), "a note is not bytes"),
    "a key of another shape": lambda m, t: (lambda: records.note_slot((1, 2)), "a notebook slot needs a key of two ids and two digests"),
    "an empty endpoint id": lambda m, t: (lambda: records.note_slot(note_key()._replace(endpoint="")),
                                          "a notebook slot needs an endpoint id that is a string, not empty"),
    "an objective id that is no string": lambda m, t: (lambda: records.note_slot(note_key()._replace(objective=7)),
                                                       "a notebook slot needs an objective id that is a string, not empty"),
    "an entry JSON cannot write": lambda m, t: (lambda: records.note_key(dict(NOTE_ENTRY, port=object()), NOTE_OBJECTIVE, NOTE_TEXT),
                                                "a notebook slot needs a signed endpoint entry JSON can write"),
    "a slot that is a symbolic link": slot_a_link,
    "a slot that is a folder": slot_a_folder,
    "a slot that is a pipe": slot_a_fifo,
    "a slot longer than any sealed note": slot_too_long,
    "a read through a linked notebook folder": read_through_a_linked_notebook,
    "a write through a linked notebook folder": write_through_a_linked_notebook,
    "a notebook folder that could not be made": folder_not_made,
    "a slot removal that fails": slot_a_folder_removed,
    "a closed engagement": closed_notebook,
    "a notebook folder that fails to open for a seal": folder_not_opened,
}


@pytest.mark.parametrize("case", NOTEBOOK_REFUSALS.values(), ids=NOTEBOOK_REFUSALS.keys())
def test_each_refusal_of_the_notebook_store_says_its_whole_message(monkeypatch, tmp_path, case):
    sealed.key(ENGAGEMENT)
    call, words = case(monkeypatch, tmp_path)
    with pytest.raises(records.RecordError) as refused:
        call()
    assert str(refused.value) == words


# The mutation run on the moved head: each test below kills mutants of the notebook store that no test
# held, named by their records.py line at 76794626. Each failed on its mutant in a scratch export and passes on the code.


def _closed_marker() -> Path:
    marker = audit.closed_path(ENGAGEMENT)
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("closed\n")
    return marker


def _marker_after(monkeypatch, looks: int, between=None) -> None:
    """audit.marker_there saying no marker for its first `looks` calls and a marker from then on, as when close writes
    its marker while a notebook call runs; `between` runs at the first look that sees it."""
    seen: list[str] = []

    def there(engagement):
        seen.append(engagement)
        if len(seen) == looks + 1 and between is not None:
            between()
        return len(seen) > looks

    monkeypatch.setattr(audit, "marker_there", there)


def _flushes(monkeypatch) -> list:
    """Each paths.flush the store makes, as ("folder", its inode) or ("file", its size at the flush), before it flushes."""
    real, seen = records.paths.flush, []

    def flush(fd):
        held = os.fstat(fd)
        seen.append(("folder", held.st_ino) if stat.S_ISDIR(held.st_mode) else ("file", held.st_size))
        return real(fd)

    monkeypatch.setattr(records.paths, "flush", flush)
    return seen


def _fds() -> int:
    """How many descriptors this process holds open."""
    return len(os.listdir("/dev/fd"))


def test_a_slot_key_hashes_its_entry_and_ids_as_utf_8_and_refuses_a_number_json_cannot_write():
    # records.py:1146 and 1164: a character past ASCII in the entry or an id is hashed as its UTF-8 bytes, never as a
    # JSON escape, so a slot keeps the name it was written under; NaN and the infinities are no JSON and are refused.
    entry = dict(NOTE_ENTRY, id="endpoint-café", path="/v1/chät")
    key = records.note_key(entry, "objective-ü", NOTE_TEXT)
    canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    assert key.entry_sha256 == hashlib.sha256(canonical).hexdigest()
    bound = json.dumps(list(key), separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    assert records.note_slot(key) == hashlib.sha256(b"knight/notebook\x00" + bound).hexdigest()
    for number in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(records.RecordError, match="a signed endpoint entry JSON can write"):
            records.note_key(dict(NOTE_ENTRY, port=number), NOTE_OBJECTIVE, NOTE_TEXT)


def test_seal_note_refuses_a_note_the_check_refuses_whoever_calls_it():
    # records.py:1186 and 1188: the seal itself checks the note and refuses it in the slot's words.
    card = sealed.key(ENGAGEMENT)
    for note, words in ((b"", "the note is empty"), (b"a {brace}", "the note holds a brace, which a template could read")):
        with pytest.raises(records.RecordError) as refused:
            records.seal_note(card, note_key(), note)
        assert str(refused.value) == f"{slot_words()} is refused: {words}"


def test_a_notebook_whose_chain_cannot_be_read_raises_chain_unread_with_its_cause(monkeypatch):
    # records.py:1202: the card's ChainUnread reaches the caller as ChainUnread, with its cause, for an empty slot too.
    sealed.key(ENGAGEMENT)
    cause = OSError("a stand-in cause")

    def unread(engagement):
        raise records.ChainUnread("a stand-in chain that cannot be read", cause)

    monkeypatch.setattr(records, "queue_card", unread)
    for call in (lambda: records.open_note(ENGAGEMENT, note_key()), lambda: records.write_note(ENGAGEMENT, note_key(), NOTE)):
        with pytest.raises(records.ChainUnread) as refused:
            call()
        assert str(refused.value) == (f"the notebook of engagement {ENGAGEMENT!r} cannot be sealed or opened: a stand-in "
                                      "chain that cannot be read")
        assert refused.value.cause is cause


def test_no_notebook_call_leaves_a_descriptor_open(tmp_path):
    # records.py:1228, 1265, 1326, 1379, 1430 and 1499: each call closes every folder it opened, whichever way it ends.
    sealed.key(ENGAGEMENT)

    def cycle():
        records.write_note(ENGAGEMENT, note_key(), NOTE)
        records.open_note(ENGAGEMENT, note_key())
        staged = records.stage_note(ENGAGEMENT, note_key(), b"a staged note")
        records.place_note(ENGAGEMENT, note_key(), staged)
        records.take_note(ENGAGEMENT, note_key())
        records.write_note(ENGAGEMENT, note_key(), NOTE)
        records.remove_note(ENGAGEMENT, note_key())

    cycle()
    staged: list[str] = []
    steps = {"a write": lambda: records.write_note(ENGAGEMENT, note_key(), NOTE),
             "an open": lambda: records.open_note(ENGAGEMENT, note_key()),
             "a stage": lambda: staged.append(records.stage_note(ENGAGEMENT, note_key(), b"a staged note")),
             "a place": lambda: records.place_note(ENGAGEMENT, note_key(), staged[0]),
             "a take": lambda: records.take_note(ENGAGEMENT, note_key()),
             "a removal": lambda: records.remove_note(ENGAGEMENT, note_key())}
    for name, step in steps.items():
        before = _fds()
        step()
        assert _fds() == before, name
    # A read through a notebook folder that is a link fails at the last folder, and closes the ones above it.
    notebook_a_link(tmp_path)
    with pytest.raises(records.RecordError):
        records.open_note(ENGAGEMENT, note_key())
    before = _fds()
    with pytest.raises(records.RecordError):
        records.open_note(ENGAGEMENT, note_key())
    assert _fds() == before


def test_an_engagement_with_no_notebook_folder_has_empty_slots_whatever_the_working_folder_holds(monkeypatch, tmp_path):
    # records.py:1259, 1407 and 1484: a missing notebook folder is an empty slot to open, take or remove, and no call
    # reaches a name in the working folder in its place.
    sealed.key(ENGAGEMENT)
    working = tmp_path / "working"
    working.mkdir()
    stray = working / note_file().name
    stray.write_bytes(b"a file of the working folder, named as the slot is")
    monkeypatch.chdir(working)
    assert not records.notebook_dir(ENGAGEMENT).exists()
    assert records.open_note(ENGAGEMENT, note_key()) is None
    assert records.take_note(ENGAGEMENT, note_key()) is None
    assert records.remove_note(ENGAGEMENT, note_key()) is False and records.remove_notes(ENGAGEMENT) == 0
    assert [p.name for p in working.iterdir()] == [stray.name]
    assert stray.read_bytes() == b"a file of the working folder, named as the slot is"


def test_a_note_the_check_refuses_is_refused_before_the_card_is_read_or_a_folder_made():
    # records.py:1289 and 1291: stage_note checks the note first, so a closed engagement refuses it for the note.
    sealed.key(ENGAGEMENT)
    _closed_marker()
    with pytest.raises(records.RecordError) as refused:
        records.stage_note(ENGAGEMENT, note_key(), b"")
    assert str(refused.value) == f"{slot_words()} is refused: the note is empty"
    assert not records.notebook_dir(ENGAGEMENT).exists()


def test_a_seal_that_meets_close_takes_back_the_notebook_folder_it_made(monkeypatch):
    # records.py:1305: the folder a seal made is its own to take back once the engagement turns out closed.
    sealed.key(ENGAGEMENT)
    # Close writes its marker once the seal has made the folder: the card's look sees none, the seal's last look sees it.
    monkeypatch.setattr(audit, "marker_there", lambda engagement: records.notebook_dir(engagement).exists())
    with pytest.raises(records.RecordError, match="is closed"):
        records.stage_note(ENGAGEMENT, note_key(), NOTE)
    assert not records.notebook_dir(ENGAGEMENT).exists()


def test_a_staged_note_whose_flush_fails_is_refused_and_leaves_no_staging_name(monkeypatch):
    # records.py:1318, 1321 and 1323: a write that fails after its staging file was made removes it and raises.
    sealed.key(ENGAGEMENT)
    records.write_note(ENGAGEMENT, note_key(), NOTE)
    real = records.paths.flush

    def failing(fd):
        if stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        return real(fd)

    monkeypatch.setattr(records.paths, "flush", failing)
    with pytest.raises(records.RecordError) as refused:
        records.stage_note(ENGAGEMENT, note_key(), b"a later note")
    assert str(refused.value) == f"cannot write {slot_words()}: {os.strerror(errno.EIO)}"
    assert [p.name for p in records.notebook_dir(ENGAGEMENT).iterdir()] == [note_file().name]


def test_each_change_to_the_notebook_is_flushed_to_the_drive(monkeypatch):
    # records.py:1311, 1312, 1315, 1366, 1425 and 1493: a staged note is written out whole and flushed before its folder
    # is, and the folder is flushed after each move, take and removal.
    sealed.key(ENGAGEMENT)
    folder = notebook_folder()
    inode = folder.stat().st_ino
    seen = _flushes(monkeypatch)
    staged = records.stage_note(ENGAGEMENT, note_key(), NOTE)
    assert seen == [("file", (folder / staged).stat().st_size), ("folder", inode)]
    seen.clear()
    records.place_note(ENGAGEMENT, note_key(), staged)
    assert seen == [("folder", inode)]
    seen.clear()
    assert records.take_note(ENGAGEMENT, note_key()) == NOTE
    assert seen == [("folder", inode)]
    seen.clear()
    assert records.remove_note(ENGAGEMENT, note_key("elsewhere")) is True
    assert seen == [("folder", inode)]


def test_a_staged_note_put_once_the_engagement_is_closed_leaves_the_slot_as_it_was():
    # records.py:1357: the closed marker seen before the move refuses it, so the slot keeps its earlier note.
    sealed.key(ENGAGEMENT)
    records.write_note(ENGAGEMENT, note_key(), NOTE)
    staged = records.stage_note(ENGAGEMENT, note_key(), b"a later note")
    before = note_file().read_bytes()
    marker = _closed_marker()
    with pytest.raises(records.RecordError) as refused:
        records.place_note(ENGAGEMENT, note_key(), staged)
    assert str(refused.value) == f"nothing can be sealed for engagement {ENGAGEMENT!r}: {closed_words(marker)}"
    assert [p.name for p in records.notebook_dir(ENGAGEMENT).iterdir()] == [note_file().name]
    assert note_file().read_bytes() == before


def test_a_staged_note_whose_notebook_folder_is_gone_is_refused_and_no_folder_made():
    # records.py:1348 and 1354: place_note opens the folder without making it, and a folder that is gone is refused.
    sealed.key(ENGAGEMENT)
    staged = records.stage_note(ENGAGEMENT, note_key(), NOTE)
    shutil.rmtree(records.notebook_dir(ENGAGEMENT))
    with pytest.raises(records.RecordError) as refused:
        records.place_note(ENGAGEMENT, note_key(), staged)
    assert str(refused.value) == (f"nothing can be sealed for engagement {ENGAGEMENT!r}: cannot write {slot_words()}: "
                                  "its folder is gone")
    assert not records.notebook_dir(ENGAGEMENT).exists()


def test_a_note_put_while_close_writes_its_marker_is_taken_back(monkeypatch):
    # records.py:1358, 1370, 1371, 1372, 1373 and 1374: the move done, a marker seen after it takes the note back, the
    # folder is flushed again, and the call is refused in the closed words.
    sealed.key(ENGAGEMENT)
    staged = records.stage_note(ENGAGEMENT, note_key(), NOTE)
    folder = records.notebook_dir(ENGAGEMENT)
    seen = _flushes(monkeypatch)
    _marker_after(monkeypatch, 1)
    with pytest.raises(records.RecordError, match="is closed"):
        records.place_note(ENGAGEMENT, note_key(), staged)
    assert list(folder.iterdir()) == []
    assert seen == [("folder", folder.stat().st_ino)] * 2


def test_a_note_taken_back_after_close_is_known_by_its_name_never_through_a_link(monkeypatch, tmp_path):
    # records.py:1358 and 1370 (follow_symlinks): what the move put on the slot's name is taken back only while that
    # name still holds it, each looked at without following a link.
    sealed.key(ENGAGEMENT)
    folder = notebook_folder()
    target = tmp_path / "a file a link points at"
    target.write_bytes(b"not a note")
    # A staging name that is a link: the move puts the link on the slot, and the link is what is taken back.
    linked = f".{records.note_slot(note_key())}.note.{'c' * 16}.part"
    (folder / linked).symlink_to(target)
    with monkeypatch.context() as closing:
        _marker_after(closing, 1)
        with pytest.raises(records.RecordError, match="is closed"):
            records.place_note(ENGAGEMENT, note_key(), linked)
    assert not os.path.lexists(note_file()) and target.read_bytes() == b"not a note"
    # A link put at the slot's name after the move, to the very file the move put there, is another file: it stays.
    staged = records.stage_note(ENGAGEMENT, note_key(), NOTE)
    aside = folder / "moved-aside"

    def relinked():
        os.rename(note_file(), aside)
        note_file().symlink_to(aside)

    _marker_after(monkeypatch, 1, relinked)
    with pytest.raises(records.RecordError, match="is closed"):
        records.place_note(ENGAGEMENT, note_key(), staged)
    assert os.path.islink(note_file()) and aside.is_file()


def test_a_take_of_an_empty_slot_reads_no_card():
    # records.py:1412: a slot with nothing to rename is empty, and no card is read for it, so a closed engagement too.
    sealed.key(ENGAGEMENT)
    notebook_folder()
    _closed_marker()
    assert records.take_note(ENGAGEMENT, note_key()) is None


def test_a_take_whose_rename_or_read_fails_is_refused_in_the_slot_s_words(monkeypatch):
    # records.py:1414 and 1420: a rename that fails leaves the slot, a read that fails loses the taken file; each raises.
    sealed.key(ENGAGEMENT)
    records.write_note(ENGAGEMENT, note_key(), NOTE)
    folder = records.notebook_dir(ENGAGEMENT)
    eio = os.strerror(errno.EIO)

    def failing(*args, **kwargs):
        raise OSError(errno.EIO, eio)

    with monkeypatch.context() as broken:
        broken.setattr(records.os, "rename", failing)
        with pytest.raises(records.RecordError) as refused:
            records.take_note(ENGAGEMENT, note_key())
    assert str(refused.value) == f"{slot_words()} cannot be taken: {eio}"
    assert [p.name for p in folder.iterdir()] == [note_file().name]
    with monkeypatch.context() as broken:
        broken.setattr(records, "_read_at", failing)
        with pytest.raises(records.RecordError) as refused:
            records.take_note(ENGAGEMENT, note_key())
    assert str(refused.value) == f"{slot_words()} is a symbolic link or cannot be read: {eio}"
    assert list(folder.iterdir()) == []


# --- A framed member is sealed under a temporary name and linked once its call is done --
# Each test below failed before its change: records.py had no stage_stream, so a member could only be stored whole
# once the stream it came from had been read to its end.


def test_a_member_linked_only_after_the_final_frame():
    card = sealed.key(ENGAGEMENT)
    folder = records.engagement_dir(ENGAGEMENT) / "evidence"
    data = CANARY * 3000
    digest = hashlib.sha256(data).hexdigest()
    path = records.evidence_path(ENGAGEMENT, card.name_key, digest)
    staged = records.stage_stream(ENGAGEMENT, [data[:5000], data[5000:]])
    assert staged.digest == digest
    # The member is sealed and flushed under a dot-named temporary file; its keyed name does not exist yet.
    assert not path.exists()
    (temp,) = folder.iterdir()
    assert temp == staged.temp and temp.name.startswith(".") and CANARY not in temp.read_bytes()
    # Linking gives it its keyed name and removes the temporary one.
    assert records.link_staged(staged) == digest
    assert list(folder.iterdir()) == [path]
    assert sealed.evidence_bytes(ENGAGEMENT, digest) == data
    # A discard after the link leaves the kept object as it is.
    records.discard_staged(staged)
    assert list(folder.iterdir()) == [path]


def test_a_member_staged_for_an_engagement_closed_before_its_link_is_not_linked():
    sealed.key(ENGAGEMENT)
    folder = records.engagement_dir(ENGAGEMENT) / "evidence"
    staged = records.stage_stream(ENGAGEMENT, [CANARY])
    marker = audit.closed_path(ENGAGEMENT)
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("closed\n")
    with pytest.raises(records.RecordError, match="closed"):
        records.link_staged(staged)
    assert list(folder.iterdir()) == []


def test_a_failed_stream_leaves_no_temporary_file():
    sealed.key(ENGAGEMENT)
    folder = records.engagement_dir(ENGAGEMENT) / "evidence"

    def source():
        yield CANARY * 4000
        raise OSError(5, "the tool's pipe broke")

    with pytest.raises(OSError, match="pipe broke"):
        records.stage_stream(ENGAGEMENT, source())
    assert folder.is_dir() and list(folder.iterdir()) == []
    # A member staged whole and then discarded, because a later frame failed, leaves nothing either.
    staged = records.stage_stream(ENGAGEMENT, [CANARY])
    assert list(folder.iterdir()) == [staged.temp]
    records.discard_staged(staged)
    assert list(folder.iterdir()) == []
    records.discard_staged(staged)


# --- Mutant pass: what stage_stream and link_staged do on the paths the tests above left open ---
# Each test below was written against a mutant of records.py that every earlier test let pass.


def test_a_staged_member_cannot_be_pointed_at_another_file():
    # run.FramedCapture holds each Staged until the call is classed; nothing may repoint its temporary or keyed name.
    sealed.key(ENGAGEMENT)
    staged = records.stage_stream(ENGAGEMENT, [CANARY])
    for field in ("engagement", "digest", "temp", "path", "folder"):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(staged, field, Path("elsewhere"))
    records.discard_staged(staged)


def test_a_staged_member_is_flushed_whole_before_it_waits_for_its_link(monkeypatch):
    # stage_stream flushes the file as store_stream does: every sealed byte is in it when it reaches the drive.
    sealed.key(ENGAGEMENT)
    data = CANARY * 10000
    real_flush, flushed = records.paths.flush, []

    def spy(fd):
        held = os.fstat(fd)
        flushed.append(("folder" if stat.S_ISDIR(held.st_mode) else "file", held.st_size))
        real_flush(fd)

    monkeypatch.setattr(records.paths, "flush", spy)
    staged = records.stage_stream(ENGAGEMENT, [data[:5000], data[5000:]])
    assert [held for held in flushed if held[0] == "file"] == [("file", staged.temp.stat().st_size)]
    records.discard_staged(staged)


def test_a_stream_whose_engagement_is_purged_while_it_is_staged_raises_the_streams_own_error():
    # Closing the engagement removes its evidence folder whole, the temporary file with it. A source that then fails
    # is the error the caller gets, never a complaint that the temporary file was already gone.
    sealed.key(ENGAGEMENT)
    folder = records.engagement_dir(ENGAGEMENT) / "evidence"

    def source():
        yield CANARY * 4000
        shutil.rmtree(folder)
        raise OSError(5, "the tool's pipe broke")

    with pytest.raises(OSError, match="pipe broke"):
        records.stage_stream(ENGAGEMENT, source())
    assert not folder.exists()


def test_a_link_never_follows_a_link_put_at_the_temporary_name(tmp_path):
    # A symbolic link put in place of the temporary file is linked as the link it is: the keyed name never becomes a
    # second name of the file it points at.
    sealed.key(ENGAGEMENT)
    staged = records.stage_stream(ENGAGEMENT, [CANARY])
    planted = tmp_path / "planted"
    planted.write_bytes(b"bytes nobody sealed")
    staged.temp.unlink()
    staged.temp.symlink_to(planted)
    records.link_staged(staged)
    assert not staged.temp.exists() and not staged.temp.is_symlink()
    assert staged.path.is_symlink() and os.lstat(staged.path).st_ino != planted.stat().st_ino
    assert planted.stat().st_nlink == 1


def test_a_member_staged_for_an_engagement_closed_and_purged_before_its_link_is_refused_as_closed():
    # The close marks the engagement closed and removes its evidence folder whole, the temporary file with it; the
    # link is refused for the close, and the temporary file it can no longer find adds no error of its own.
    sealed.key(ENGAGEMENT)
    folder = records.engagement_dir(ENGAGEMENT) / "evidence"
    staged = records.stage_stream(ENGAGEMENT, [CANARY])
    marker = audit.closed_path(ENGAGEMENT)
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("closed\n")
    shutil.rmtree(folder)
    with pytest.raises(records.RecordError, match="closed"):
        records.link_staged(staged)
    assert not folder.exists()


# --- A5: a closed marker that is a link to nowhere ------------------------------------------------------------------
# T5 to T7 of the plan. Each failed first: _card, queue_card and _tool_card asked closed_path(...).exists(), which
# follows a link, so a marker that is a link to nowhere read as an open engagement. Each refusal is held to its own
# words, since the keystore below each of them refuses a closed engagement in other words.


def marker_to_nowhere(engagement: str = ENGAGEMENT) -> Path:
    marker = audit.closed_path(engagement)
    marker.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(marker.parent / "nowhere", marker)
    assert marker.is_symlink() and not marker.exists()
    return marker


def closed_words(marker: Path, engagement: str = ENGAGEMENT) -> str:
    return f"engagement {engagement} is closed ({marker}); reopening it needs a new engagement id"


def test_evidence_of_an_engagement_whose_closed_marker_is_a_link_to_nowhere_is_refused_by_the_writer():
    # The card this process holds from before the close seals nothing.
    sealed.key(ENGAGEMENT)
    marker = marker_to_nowhere()
    with pytest.raises(records.RecordError) as refused:
        records.store_evidence(ENGAGEMENT, NMAP)
    assert str(refused.value) == f"nothing can be sealed for engagement {ENGAGEMENT!r}: {closed_words(marker)}"
    assert not (records.engagement_dir(ENGAGEMENT) / "evidence").exists()


def test_the_queue_card_of_an_engagement_whose_closed_marker_is_a_link_to_nowhere_is_refused():
    sealed.key(ENGAGEMENT)
    marker = marker_to_nowhere()
    with pytest.raises(records.RecordError) as refused:
        records.queue_card(ENGAGEMENT)
    assert str(refused.value) == (f"engagement {ENGAGEMENT!r} has no payload key here for its queued call documents: "
                                  f"{closed_words(marker)}")


def test_a_tool_key_of_an_engagement_whose_closed_marker_is_a_link_to_nowhere_is_neither_stored_nor_opened():
    sealed.key(ENGAGEMENT)
    records.write_tool_key(ENGAGEMENT, SOURCE, TOOL_CANARY)
    before = tool_key_file().read_bytes()
    marker = marker_to_nowhere()
    words = f"the API key of source {SOURCE!r} in engagement {ENGAGEMENT!r} cannot be sealed or opened: {closed_words(marker)}"
    for refused_by in (lambda: records.write_tool_key(ENGAGEMENT, SOURCE, b"KNIGHTREPLACEMENTKEY0000"),
                       lambda: records.open_tool_key(ENGAGEMENT, SOURCE)):
        with pytest.raises(records.RecordError) as refused:
            refused_by()
        assert str(refused.value) == words
    assert tool_key_file().read_bytes() == before


# --- Reader.evidence_bytes: sealed evidence read back, for report lint alone ----------------------------------------



def kept(data: bytes, engagement: str = ENGAGEMENT) -> dict:
    """`data` kept as evidence of `engagement`, its key made first; the body a record of it would hold."""
    sealed.key(engagement)
    return {"evidence_sha256": records.store_evidence(engagement, data)}


def refusal(read) -> str:
    with pytest.raises(records.RecordError) as caught:
        read()
    return str(caught.value)


def test_evidence_bytes_returns_the_stored_bytes_once_they_match_their_hash():
    body = kept(NMAP)
    reader = records.open(ENGAGEMENT)
    got = reader.evidence_bytes(body, "r.json", len(NMAP))
    assert type(got) is bytes and got == NMAP == sealed.evidence_bytes(ENGAGEMENT, body["evidence_sha256"])
    # A cap with room to spare reads the same bytes, and so does no evidence at all under a cap of nothing.
    assert reader.evidence_bytes(body, "r.json", parse.MAX_INPUT) == NMAP
    assert reader.evidence_bytes(kept(b""), "r.json", 0) == b""
    # Evidence that fills a whole number of chunks, the shape whose last chunk is a full one.
    for size in (evidence.CHUNK, 2 * evidence.CHUNK, 2 * evidence.CHUNK + 1):
        data = bytes(range(256)) * (size // 256) + b"x" * (size % 256)
        assert reader.evidence_bytes(kept(data), "r.json", size) == data


def break_evidence(how: str) -> dict:
    """A body naming evidence the reader must refuse, broken as `how` says."""
    body = kept(NMAP)
    digest = body["evidence_sha256"]
    path = sealed.evidence_file(ENGAGEMENT, digest)
    if how == "missing":
        path.unlink()
    elif how == "other bytes":
        sealed.write_evidence(ENGAGEMENT, digest, NMAP + b" ")
    elif how == "one changed byte":
        blob = bytearray(path.read_bytes())
        blob[-1] ^= 0x01
        path.unlink()
        path.write_bytes(bytes(blob))
    elif how == "cut":
        blob = path.read_bytes()
        path.unlink()
        path.write_bytes(blob[:-1])
    elif how == "another engagement":
        blob = sealed.blob(OTHER, records.EVIDENCE, NMAP)
        path.unlink()
        path.write_bytes(blob)
    elif how == "another kind":
        blob = sealed.blob(ENGAGEMENT, records.RUN, NMAP)
        path.unlink()
        path.write_bytes(blob)
    elif how == "not sealed":
        path.unlink()
        path.write_bytes(NMAP)
    elif how == "a directory":
        path.unlink()
        path.mkdir()
    else:
        body = {"evidence_sha256": how}
    return body


BROKEN = ["missing", "other bytes", "one changed byte", "cut", "another engagement", "another kind", "not sealed", "a directory"]
NO_DIGEST = ["../../etc/passwd", "A" * 64, "a" * 63, "a" * 65, "", None, 7, ["a" * 64]]


@pytest.mark.parametrize("how", [*BROKEN, *NO_DIGEST], ids=[*BROKEN, "a path", "capitals", "63 digits", "65 digits", "empty", "none", "a number", "a list"])
def test_evidence_bytes_refuses_what_evidence_digest_refuses_in_the_same_words(how):
    # The bytes come back only after the check evidence_digest makes: whatever that refuses, this refuses, and says the
    # same, so no evidence a claim could not rest on is ever handed to a caller.
    body = break_evidence(how) if isinstance(how, str) and how in BROKEN else {"evidence_sha256": how}
    if how in NO_DIGEST:
        sealed.key(ENGAGEMENT)
    reader = records.open(ENGAGEMENT)
    said = refusal(lambda: reader.evidence_digest(body, "r.json"))
    assert refusal(lambda: reader.evidence_bytes(body, "r.json", parse.MAX_INPUT)) == said
    assert "r.json" in said


def test_evidence_bytes_takes_a_cap_from_its_caller_and_refuses_a_larger_file(monkeypatch):
    data = b"k" * 1000
    body = kept(data)
    digest = body["evidence_sha256"]
    stored = sealed.evidence_file(ENGAGEMENT, digest).stat().st_size
    reader = records.open(ENGAGEMENT)
    opened = spy(monkeypatch, "_open")
    # Every read of the stored file is watched, on the paths that return as on those that refuse: each call reads it
    # once, and asks for no more than the bound and one byte, or than the file holds and one byte when that is less.
    sizes = watch_reads(monkeypatch, sealed.evidence_file(ENGAGEMENT, digest))
    assert stored < records.sealed_bound(999) and reader.evidence_bytes(body, "r.json", 1000) == data and len(opened) == 1
    # One byte past the cap: the sealed file is within what a capped one could take, so it is opened, then refused.
    larger = f"evidence {digest} cited by record r.json holds more than 999 bytes, the most its reader takes"
    assert refusal(lambda: reader.evidence_bytes(body, "r.json", 999)) == larger and len(opened) == 2
    # Far past the cap: refused in the same words before anything is opened, and no more of the file is taken than a
    # capped one could hold, plus the one byte that shows it is larger.
    assert stored > records.sealed_bound(10) + 1
    assert refusal(lambda: reader.evidence_bytes(body, "r.json", 10)) == larger.replace("999", "10") and len(opened) == 2
    assert sizes == [stored + 1, stored + 1, records.sealed_bound(10) + 1]
    # A cap far past what any machine holds asks for no more than the file and one byte, so it reserves no such room.
    for huge in (2 ** 40, sys.maxsize, 2 ** 70):
        assert reader.evidence_bytes(body, "r.json", huge) == data
    assert sizes[3:] == [stored + 1] * 3 and len(opened) == 5
    # evidence_digest reads the file whole, as it always did: the cap is the new method's alone.
    assert reader.evidence_digest(body, "r.json") == digest and sizes[6:] == [-1] and len(opened) == 6


class Watched:
    """A file opened for reading that notes the size of each read asked of it."""

    def __init__(self, handle, sizes: list) -> None:
        self.handle, self.sizes = handle, sizes

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.handle.close()

    def read(self, size: int = -1) -> bytes:
        self.sizes.append(size)
        return self.handle.read(size)

    def fileno(self) -> int:
        return self.handle.fileno()


def watch_reads(monkeypatch, watched: Path) -> list:
    """Note the size of every read of `watched` made through Path.open, which Path.read_bytes goes through too."""
    real, sizes = Path.open, []

    def opened(self, *args, **kwargs):
        handle = real(self, *args, **kwargs)
        return Watched(handle, sizes) if self == watched else handle

    monkeypatch.setattr(Path, "open", opened)
    return sizes


def test_the_bound_on_a_sealed_file_is_exact_at_its_edge(monkeypatch):
    # A stored file of exactly the bound is opened (and here fails its seal); one byte more is refused as too large
    # before it is opened. So no file a capped plaintext could seal to is turned away unread.
    body = kept(NMAP)
    digest = body["evidence_sha256"]
    path = sealed.evidence_file(ENGAGEMENT, digest)
    reader = records.open(ENGAGEMENT)
    bound = records.sealed_bound(len(NMAP))
    opened = spy(monkeypatch, "_open")
    for size, words in ((bound, "no longer matches its hash, or was not sealed for this engagement"),
                        (bound + 1, f"holds more than {len(NMAP)} bytes, the most its reader takes")):
        path.unlink()
        path.write_bytes(b"\0" * size)
        assert words in refusal(lambda: reader.evidence_bytes(body, "r.json", len(NMAP))), size
    assert len(opened) == 1


def chunks(size: int) -> int:
    """How many chunks evidence.Writer seals for a plaintext of `size` bytes: one for none, and a full last one."""
    return max(1, -(-size // evidence.CHUNK))


@pytest.mark.parametrize("size", [0, 1, evidence.CHUNK - 1, evidence.CHUNK, evidence.CHUNK + 1, 47 * evidence.CHUNK, 1000 * evidence.CHUNK - 1,
                                  parse.MAX_INPUT, 64 * 1024 * 1024 + 1])
def test_the_bound_counts_a_tag_for_every_chunk_and_the_longest_head(size):
    # Worked from the format, with nothing sealed: the longest header (a kind of 32 bytes, an engagement id of 128),
    # the hybrid suite's sealed key, the plaintext, and one tag for each chunk of it. The rounding in SEALED_HEAD is
    # under 47 tags, so a bound that forgot the tags would pass every sealed size a test can afford and refuse a real
    # run's 16 MiB of output.
    longest = max(kem.enc_length() for kem in evidence._KEMS.values())
    assert longest == evidence._KEMS[evidence.HYBRID].enc_length() == 1120 and set(evidence._KEMS) == {evidence.HYBRID, evidence.X25519}
    head = len(evidence.Header("e" * 128, "k" * 32).encode(evidence.HYBRID)) + longest + evidence._SEALED_KEY
    assert head == 168 + 1120 + 48 <= records.SEALED_HEAD < head + 47 * evidence.TAG
    assert records.sealed_bound(size) >= size + chunks(size) * evidence.TAG + head
    assert records.sealed_bound(size) - size - records.SEALED_HEAD == (size // evidence.CHUNK + 1) * evidence.TAG


@pytest.mark.parametrize("engagement", [ENGAGEMENT, "e" * 128])
@pytest.mark.parametrize("size", [0, 1, evidence.CHUNK - 1, evidence.CHUNK, evidence.CHUNK + 1, 3 * evidence.CHUNK, 64 * evidence.CHUNK])
def test_no_sealed_file_of_a_capped_plaintext_is_past_the_bound(engagement, size):
    # The bound has room for the longest header and for the hybrid suite's sealed key, the larger of the two suites.
    # 64 chunks is past what the rounding in SEALED_HEAD alone would cover, so the tags are counted here on a real file.
    data = b"z" * size
    body = kept(data, engagement)
    stored = sealed.evidence_file(engagement, body["evidence_sha256"]).stat().st_size
    assert stored <= records.sealed_bound(size) and stored > size + chunks(size) * evidence.TAG
    assert size < 64 * evidence.CHUNK or stored > size + records.SEALED_HEAD
    assert records.open(engagement).evidence_bytes(body, "r.json", size) == data


@pytest.mark.parametrize("limit", [-1, True, False, 1.0, None, "10"])
def test_evidence_bytes_refuses_a_cap_that_is_no_whole_number_of_bytes(limit, monkeypatch):
    body = kept(NMAP)
    opened = spy(monkeypatch, "_open")
    assert refusal(lambda: records.open(ENGAGEMENT).evidence_bytes(body, "r.json", limit)) == "evidence cited by record r.json was asked for with no size cap"
    assert opened == []


def test_evidence_bytes_opens_evidence_of_the_readers_own_engagement_only():
    mine, theirs = kept(NMAP), kept(NMAP + b"\n", OTHER)
    # Another engagement's evidence is not under this reader's names at all.
    assert refusal(lambda: records.open(ENGAGEMENT).evidence_bytes(theirs, "r.json", parse.MAX_INPUT)) == \
        f"evidence {theirs['evidence_sha256']} cited by record r.json is missing"
    # Put under this engagement's name for that hash, it is still sealed for the other one, and stays shut.
    blob = sealed.evidence_file(OTHER, theirs["evidence_sha256"]).read_bytes()
    sealed.evidence_file(ENGAGEMENT, theirs["evidence_sha256"]).write_bytes(blob)
    said = refusal(lambda: records.open(ENGAGEMENT).evidence_bytes(theirs, "r.json", parse.MAX_INPUT))
    assert "no longer matches its hash, or was not sealed for this engagement" in said and f"belongs to another engagement, not {ENGAGEMENT}" in said
    assert OTHER not in said
    assert records.open(ENGAGEMENT).evidence_bytes(mine, "r.json", parse.MAX_INPUT) == NMAP
    assert records.open(OTHER).evidence_bytes(theirs, "r.json", parse.MAX_INPUT) == NMAP + b"\n"


USE = re.compile(r"\bevidence_bytes\b")
# The folders of the repository that hold Python a release runs, tests left out.
SHIPPED = ("src", "scripts", "lab", "containers", "sandbox")


def shipped_python() -> dict[str, str]:
    """Every Python file under a folder of SHIPPED, by its path from the repository's root, with its text."""
    return {str(path.relative_to(ROOT)): path.read_text(encoding="utf-8")
            for top in SHIPPED for path in sorted((ROOT / top).rglob("*.py"))}


def uses_of(tree: ast.AST, name: str) -> list[ast.AST]:
    """Every place code under `tree` reads the name `name`: as an attribute, as a bare name, or imported."""
    return [node for node in ast.walk(tree)
            if isinstance(node, ast.Attribute) and node.attr == name or isinstance(node, ast.Name) and node.id == name
            or isinstance(node, ast.alias) and name in (node.name, node.asname)]


def test_only_report_lint_the_reader_and_the_two_inputs_call_evidence_bytes_in_src_knight():
    # Reader.evidence_bytes is the one place a tool call's evidence is handed back in the clear. Report lint, by its rules
    # 10, 13 and 14, is one caller, and the quarantined reader (reader.py), which decodes a PyRIT call's report frame for the
    # local model, is the second. The third is the run loop's capture_member, which hands a stored capture to the call that
    # reads it. The fourth hands an artifact the operator added, never a tool's output, to the one call the gate allowed on
    # it (artifacts.sealed_bytes). The fifth cuts the files of a package out of the output of the call that took
    # them out, for the person who takes them in (artifacts._pieces). The fifth is knight output (kept.py), which shows an operator the
    # output of a tool Knight has no reader for. A sixth caller is a sixth place hostile output is read: it fails here first.
    files = shipped_python()
    assert "src/knight/records.py" in files and len(files) > 50 and {name.split("/")[0] for name in files} == set(SHIPPED)
    # No shipped file but records.py, report.py, reader.py, run.py, reader.py, artifacts.py and artifacts.py spells the method's name, in code, a comment or a string.
    named = {path for path, text in files.items() if USE.search(text)}
    assert "src/knight/records.py" in named and named <= {"src/knight/records.py", "src/knight/report.py", "src/knight/reader.py", "src/knight/run.py", "src/knight/artifacts.py", "src/knight/kept.py"}, sorted(named)
    # run.py calls it once, in capture_member, which _execute alone calls, once, and holds no string of the name.
    run_tree = ast.parse(files["src/knight/run.py"])
    run_functions = [node for node in ast.walk(run_tree) if isinstance(node, ast.FunctionDef)]
    assert [f.name for f in run_functions if uses_of(f, "evidence_bytes")] == ["capture_member"] and len(uses_of(run_tree, "evidence_bytes")) == 1
    assert [f.name for f in run_functions if uses_of(f, "capture_member")] == ["_execute"] and len(uses_of(run_tree, "capture_member")) == 1
    assert not [node for node in ast.walk(run_tree) if isinstance(node, ast.Constant) and node.value == "evidence_bytes"]
    artifacts_tree = ast.parse(files["src/knight/artifacts.py"])
    artifact_functions = [node for node in ast.walk(artifacts_tree) if isinstance(node, ast.FunctionDef)]
    assert [f.name for f in artifact_functions if uses_of(f, "evidence_bytes")] == ["_pieces", "sealed_bytes"] and len(uses_of(artifacts_tree, "evidence_bytes")) == 2
    assert not [node for node in ast.walk(artifacts_tree) if isinstance(node, ast.Constant) and node.value == "evidence_bytes"]
    assert {path for path, text in files.items() if "sealed_bytes" in text} == {"src/knight/artifacts.py", "src/knight/run.py"}
    # kept.py calls it once, in the one function that opens a call's output, which `lines` alone calls, and only the knight
    # output command imports the module.
    kept_tree = ast.parse(files["src/knight/kept.py"])
    kept_functions = [node for node in ast.walk(kept_tree) if isinstance(node, ast.FunctionDef)]
    assert [f.name for f in kept_functions if uses_of(f, "evidence_bytes")] == ["_opened"] and len(uses_of(kept_tree, "evidence_bytes")) == 1
    assert [f.name for f in kept_functions if uses_of(f, "_opened")] == ["lines"] and len(uses_of(kept_tree, "_opened")) == 1
    assert not [node for node in ast.walk(kept_tree) if isinstance(node, ast.Constant) and node.value == "evidence_bytes"]
    taken = {path: [f.name for f in ast.walk(ast.parse(text)) if isinstance(f, ast.FunctionDef) for n in ast.walk(f)
                    if isinstance(n, ast.ImportFrom) and n.module == "knight" and "kept" in [a.name for a in n.names]]
             for path, text in files.items() if re.search(r"(?m)^\s*(?:from knight )?import [\w, ]*\bkept\b|knight\.kept\b", text)}
    assert taken == {"src/knight/cli.py": ["_output"]}, taken
    # reader.py calls it once, in the one function that opens a call's evidence, which the read alone calls, and holds
    # no string of the name for a getattr to take it by.
    reader_tree = ast.parse(files["src/knight/reader.py"])
    reader_functions = [node for node in ast.walk(reader_tree) if isinstance(node, ast.FunctionDef)]
    assert [f.name for f in reader_functions if uses_of(f, "evidence_bytes")] == ["_replies"] and len(uses_of(reader_tree, "evidence_bytes")) == 1
    assert [f.name for f in reader_functions if uses_of(f, "_replies")] == ["read"] and len(uses_of(reader_tree, "_replies")) == 1
    assert not [node for node in ast.walk(reader_tree) if isinstance(node, ast.Constant) and node.value == "evidence_bytes"]
    # records.py defines it once, as a method of Reader, and no code there reads the name: no call and no second name
    # for it, so evidence_digest and every other reader stay as they were.
    tree = ast.parse(files["src/knight/records.py"])
    defined = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == "evidence_bytes"]
    (reader,) = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Reader"]
    assert len(defined) == 1 and defined[0] in reader.body and uses_of(tree, "evidence_bytes") == []
    # report.py calls it twice: in one small function that the two rules which search a call's output share, rule 10 and rule
    # 14, and in rule 13's own, which opens a listed binary. Lint alone calls those three: not where a report is built,
    # rendered or written, so no line of a report is ever made from what the method hands back.
    report_tree = ast.parse(files["src/knight/report.py"])
    functions = [node for node in ast.walk(report_tree) if isinstance(node, ast.FunctionDef)]
    assert sorted(f.name for f in functions if uses_of(f, "evidence_bytes")) == ["_call_evidence", "_rule_13"] and len(uses_of(report_tree, "evidence_bytes")) == 2
    assert [f.name for f in functions if uses_of(f, "_call_evidence")] == ["_copied", "_named_repositories"] and len(uses_of(report_tree, "_call_evidence")) == 2
    for rule in ("_copied", "_named_repositories", "_rule_13"):
        assert [f.name for f in functions if uses_of(f, rule)] == ["lint"] and len(uses_of(report_tree, rule)) == 1, rule
    # Nor does report.py hold the name as a string of its own, for a getattr to take it by.
    assert not [node for node in ast.walk(report_tree) if isinstance(node, ast.Constant) and node.value == "evidence_bytes"]
    # The other ways to the same bytes are held to the files that have them today: evidence.open_ is called from
    # records.py alone, and under src/knight no file but records.py reaches for a reader's own _open or its keys
    # (read_plan does, there, for a plan file), save findings.callback_log, which opens the callback listener's sealed
    # log for the verdict and nothing else.
    opens = {path for path, text in files.items() if re.search(r"\bopen_\(", text)}
    assert opens == {"src/knight/evidence.py", "src/knight/records.py"}, sorted(opens)

    def private_uses(node: ast.AST) -> list[ast.Attribute]:
        return [n for n in ast.walk(node) if isinstance(n, ast.Attribute) and n.attr in ("_open", "_keys", "_UNWRAPPED")
                and not (isinstance(n.value, ast.Name) and n.value.id == "self")]

    private = {path for path, text in files.items() if path.startswith("src/knight/") and private_uses(ast.parse(text))}
    assert private == {"src/knight/findings.py", "src/knight/records.py"}, sorted(private)
    findings_tree = ast.parse(files["src/knight/findings.py"])
    (callback_log,) = [node for node in findings_tree.body if isinstance(node, ast.FunctionDef) and node.name == "callback_log"]
    assert [n.attr for n in private_uses(callback_log)] == ["_keys", "_open"] and len(private_uses(findings_tree)) == 2
    # The keys a reader unwrapped stay in records.py's own cache, under a private name no other shipped file spells:
    # read through the module, imported or taken by a getattr, it would be a second way to a call's evidence.
    cached = {path for path, text in files.items() if "_UNWRAPPED" in text}
    assert cached == {"src/knight/records.py"}, sorted(cached)
    # The searches read a call, a getattr by name, an import and a second name alike, so a second caller cannot hide.
    for use in ("reader.evidence_bytes(body, name, cap)", 'getattr(reader, "evidence_bytes")', "from knight.records import evidence_bytes"):
        assert USE.search(use), use
    assert not USE.search("reader.evidence_digest(body, name)")
    hidden = ast.parse("class Reader:\n    def evidence_bytes(self): ...\n    read_back = evidence_bytes\nfrom m import evidence_bytes as e\nr.evidence_bytes()")
    assert len(uses_of(hidden, "evidence_bytes")) == 3


# paths.unplaced replaces each place whole, longest first, and leaves any other text as it is.
def test_unplaced_replaces_each_place_whole_and_longest_first():
    from knight import paths

    places = sorted([("/srv/al/.knight", paths.KNIGHT_HOME_WORDS), ("/srv/al", paths.HOME_FOLDER_WORDS), ("/srv/knight", paths.REPOSITORY_WORDS)],
                    key=lambda pair: -len(pair[0]))
    assert paths.unplaced("cannot read /srv/al/.knight/knight.toml", places) == "cannot read <Knight home>/knight.toml"
    assert paths.unplaced("socket unix:///srv/al/.docker/run/docker.sock", places) == "socket unix://~/.docker/run/docker.sock"
    assert paths.unplaced("/srv/knight/profiles/web/zap.yaml: missing", places) == "<repository>/profiles/web/zap.yaml: missing"
    for whole in ("/srv/alice/notes", "/mnt/srv/al/x", "/srv/knightly/x", "no place at all", ""):
        assert paths.unplaced(whole, places) == whole, whole
    found = paths.machine_places()
    assert found == sorted(found, key=lambda pair: -len(pair[0])) and all(len(Path(p).parts) > 1 for p, _w in found)
    assert {w for _p, w in found} <= {paths.KNIGHT_HOME_WORDS, paths.REPOSITORY_WORDS, paths.VMS_WORDS, paths.HOME_FOLDER_WORDS}


# A place followed by a full stop ends a sentence and is replaced; one followed by a name character is not that place;
# one inside a target's URL or after another path's characters is never rewritten; the pass reads the original text
# once, so a replacement makes no other place stand whole. A place after a letter that ends a word with no slash is
# found as well (below).
def test_unplaced_reads_a_sentences_full_stop_and_never_rewrites_a_urls_path():
    from knight import paths

    places = sorted([("/srv/knight", paths.KNIGHT_HOME_WORDS), ("/srv/al", paths.HOME_FOLDER_WORDS), ("/root/al", paths.REPOSITORY_WORDS)],
                    key=lambda pair: -len(pair[0]))
    assert paths.unplaced("the home folder is /srv/al.", places) == "the home folder is ~."
    assert paths.unplaced("cannot read '/srv/al/x': denied", places) == "cannot read '~/x': denied"
    assert paths.unplaced("cannot read /srv/knight/root/al/x", places) == "cannot read <Knight home>/root/al/x"
    for whole in ("/srv/al.d/x", "http://[2001:db8::1]/srv/al/x", "https://example.test/srv/al", "/mnt/srv/al/x", "1/srv/al/x"):
        assert paths.unplaced(whole, places) == whole, whole


# A place is found after an opening bracket, a brace, an angle bracket, a pipe, or a letter
# that ends a word with no slash in it, with doubled slashes before and inside it (the slashes before it are kept), and
# on a Mac in any case; elsewhere a path's case is its own.
def test_unplaced_finds_a_place_after_a_bracket_a_pipe_or_a_flag_with_doubled_slashes_and_in_any_case_on_a_mac(monkeypatch):
    from knight import paths

    places = sorted([("/srv/knight", paths.KNIGHT_HOME_WORDS), ("/srv/al", paths.HOME_FOLDER_WORDS), ("/root/al", paths.REPOSITORY_WORDS)],
                    key=lambda pair: -len(pair[0]))
    monkeypatch.setattr(paths, "CASELESS", False)
    for text, want in (("[/srv/al/x /srv/knight/y]", "[~/x <Knight home>/y]"), ("{/srv/al/x}", "{~/x}"), ("</srv/al/x>", "<~/x>"),
                       ("a|/srv/al/x", "a|~/x"), ("-v/srv/al:/data", "-v~:/data"), ("x/srv/al/y", "x~/y"),
                       ("//srv/al/x", "/~/x"), ("cannot read /srv//al/x", "cannot read ~/x"), ("file:///srv//al/x", "file://~/x")):
        assert paths.unplaced(text, places) == want, text
    for whole in ("/mnt/srv/al/x", "http://example.test/srv/al/x", "cannot read /SRV/AL/x"):
        assert paths.unplaced(whole, places) == whole, whole
    monkeypatch.setattr(paths, "CASELESS", True)
    assert paths.unplaced("cannot read /SRV/Al/x", places) == "cannot read ~/x"
    assert paths.unplaced("cannot read [/Srv/Knight//x]", places) == "cannot read [<Knight home>//x]"
    assert paths.unplaced("http://example.test/SRV/al/x", places) == "http://example.test/SRV/al/x"


# machine_places lists the longest place first, both the given and the followed form
# of a linked one, and never a place of fewer than three parts, such as / or /root.
def test_machine_places_lists_the_longest_first_both_forms_and_no_short_place(tmp_path, monkeypatch):
    from knight import gate, paths

    real = tmp_path / "real-home"
    real.mkdir()
    linked = tmp_path / "linked-home"
    linked.symlink_to(real)
    monkeypatch.setenv("KNIGHT_HOME", str(linked))
    found = dict(paths.machine_places())
    assert found[str(linked)] == found[str(real.resolve())] == paths.KNIGHT_HOME_WORDS
    assert list(found) == sorted(found, key=len, reverse=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: Path("/")))
    assert "/" not in dict(paths.machine_places())
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: Path("/root")))
    assert "/root" not in dict(paths.machine_places())
    # The virtual machines live on a drive of their own, whose name an error of their Docker daemon gives.
    monkeypatch.setenv("LIMA_HOME", "/Volumes/Quill/vms")
    assert paths.unplaced("cannot dial unix:///Volumes/Quill/vms/knight-net/sock/docker.sock") == f"cannot dial unix://{paths.VMS_WORDS}/knight-net/sock/docker.sock"
    # A folder that is two of the places keeps the words older reports gave it.
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: Path("/srv/al/own")))
    monkeypatch.setenv("LIMA_HOME", "/srv/al/own")
    assert paths.unplaced("cannot read /srv/al/own/x") == f"cannot read {paths.HOME_FOLDER_WORDS}/x"
    repo = str(gate.repo_root())
    monkeypatch.setenv("KNIGHT_HOME", str(Path(repo).parent))
    assert paths.unplaced(f"{repo}/profiles/x.yaml") == f"{paths.REPOSITORY_WORDS}/profiles/x.yaml"
