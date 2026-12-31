"""src/knight/evidence.py: the sealed object format every engagement's evidence is kept in.

Each test below failed before its fix: there was no evidence.py, so tool output
was kept in plaintext under its SHA-256 and nothing could seal it to an
engagement's public key. The keys here are made fresh in each test; the
canary is synthetic.
"""

import hashlib
import tracemalloc
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

from knight import evidence

ENGAGEMENT = "evidence-unit-001"
OTHER = "evidence-unit-002"
CANARY = b"KNIGHTCANARY21SEALME"


def keypair() -> evidence.PrivateKey:
    return evidence.PrivateKey(x25519=x25519.X25519PrivateKey.generate(),
                               mlkem768=mlkem.MLKEM768PrivateKey.generate())


def chunks(blob: bytes, prefix: int) -> list[bytes]:
    """The body of a sealed object cut into its sealed chunks, each a full chunk and its tag but the last."""
    body = blob[prefix:]
    size = evidence.CHUNK + 16
    return [body[i:i + size] for i in range(0, len(body), size)]


@pytest.mark.parametrize("suite", [evidence.HYBRID, evidence.X25519])
def test_a_sealed_object_opens_only_with_its_engagement_key(suite: int) -> None:
    key = keypair()
    header = evidence.Header(engagement=ENGAGEMENT, kind="evidence")
    data = b"open ports: 22, 80\n" + CANARY + b"\n" + bytes(range(256)) * 700
    digest = hashlib.sha256(data).hexdigest()
    blob = evidence.seal(key.public_key(), header, data, suite=suite)

    assert CANARY not in blob
    # The header is in clear, so it names no plaintext hash: a copy of the store without the chain confirms no guess.
    assert digest.encode() not in blob and bytes.fromhex(digest) not in blob
    assert evidence.open_(key, blob, header, digest) == data

    with pytest.raises(evidence.EvidenceError, match="does not open with this key"):
        evidence.open_(keypair(), blob, header, digest)
    # The refusal never says whose object it is: its words can reach a call's entry, which a bundle hands to a client.
    with pytest.raises(evidence.EvidenceError) as caught:
        evidence.open_(key, blob, evidence.Header(engagement=OTHER, kind="evidence"), digest)
    assert str(caught.value) == f"this sealed object belongs to another engagement, not {OTHER}"
    with pytest.raises(evidence.EvidenceError, match="holds evidence, not run"):
        evidence.open_(key, blob, evidence.Header(engagement=ENGAGEMENT, kind="run"), digest)
    with pytest.raises(evidence.EvidenceError, match="does not match its hash"):
        evidence.open_(key, blob, header, hashlib.sha256(b"other").hexdigest())
    # The header is bound into the key's encapsulation, so naming another engagement in it opens nothing.
    moved = blob.replace(ENGAGEMENT.encode(), OTHER.encode(), 1)
    assert moved != blob
    with pytest.raises(evidence.EvidenceError, match="does not open with this key"):
        evidence.open_(key, moved, evidence.Header(engagement=OTHER, kind="evidence"), digest)


def test_a_cut_reordered_or_unterminated_stream_is_refused() -> None:
    key = keypair()
    header = evidence.Header(engagement=ENGAGEMENT, kind="evidence")
    prefix = len(evidence.seal(key.public_key(), header, b"")) - 16
    data = bytes(range(251)) * (evidence.CHUNK * 7 // 2 // 251)
    digest = hashlib.sha256(data).hexdigest()
    blob = evidence.seal(key.public_key(), header, data)
    parts = chunks(blob, prefix)
    assert len(parts) == 4 and evidence.open_(key, blob, header, digest) == data
    head = blob[:prefix]
    exact = bytes(evidence.CHUNK * 2)
    exact_blob = evidence.seal(key.public_key(), header, exact)
    flipped = bytearray(blob)
    flipped[prefix + 5] ^= 1

    # Each case names the check that must catch it, so a stream check that stops working cannot hide behind the
    # final hash check, which every cut or reordered stream also fails.
    chunk = r"chunk \d+ of this sealed object is changed, out of order, or not the last one"
    cases = {
        "the last chunk cut off": (head + b"".join(parts[:3]), chunk),
        "a middle chunk cut out": (head + parts[0] + parts[2] + parts[3], chunk),
        "two chunks swapped": (head + parts[1] + parts[0] + parts[2] + parts[3], chunk),
        "a chunk repeated": (head + parts[0] + parts[0] + parts[1] + parts[2] + parts[3], chunk),
        "one byte cut from the end": (blob[:-1], chunk),
        "bytes after the last chunk": (blob + bytes(16), chunk),
        "a changed byte": (bytes(flipped), chunk),
        "no body at all": (head, "cut short: its last chunk is missing"),
        "the header alone": (blob[:20], "cut short"),
        "another magic": (b"XNEV" + blob[4:], "does not start with KNEV"),
        "another version": (blob[:4] + bytes([9]) + blob[5:], "format version 9"),
        "an unknown suite": (blob[:5] + bytes([7]) + blob[6:], "names suite 7"),
    }
    for case, (bad, reason) in cases.items():
        with pytest.raises(evidence.EvidenceError, match=reason):
            evidence.open_(key, bad, header, digest)
            pytest.fail(f"{case}: opened")
    # Data that fills its chunks exactly still ends on a marked last chunk, so cutting that chunk is seen too.
    exact_parts = chunks(exact_blob, prefix)
    assert len(exact_parts) == 2 and evidence.open_(key, exact_blob, header, hashlib.sha256(exact).hexdigest()) == exact
    with pytest.raises(evidence.EvidenceError, match=chunk):
        evidence.open_(key, head + exact_parts[0], header, hashlib.sha256(exact[:evidence.CHUNK]).hexdigest())


def test_the_writer_holds_one_chunk_of_plaintext(tmp_path: Path) -> None:
    key = keypair()
    header = evidence.Header(engagement=ENGAGEMENT, kind="evidence")
    piece = bytes(range(256)) * 400  # 102,400 bytes, so pieces and chunks never line up
    total = 64 * 1024 * 1024
    expected = hashlib.sha256()
    out = tmp_path / "sealed"
    with out.open("wb") as sink:
        tracemalloc.start()
        try:
            writer = evidence.Writer(key.public_key(), header, sink.write)
            sent = 0
            while sent < total:
                part = piece[:total - sent]
                writer.write(part)
                expected.update(part)
                sent += len(part)
            digest = writer.close()
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
    # 64 MiB went through; the writer held its one chunk, the chunk being sealed and the caller's piece.
    assert peak < 8 * evidence.CHUNK, peak
    assert digest == expected.hexdigest()
    assert hashlib.sha256(evidence.open_(key, out.read_bytes(), header, digest)).hexdigest() == digest
    with pytest.raises(evidence.EvidenceError, match="closed"):
        writer.write(b"more")
    with pytest.raises(evidence.EvidenceError, match="closed"):
        writer.close()


@pytest.mark.parametrize("fails_in", ["write", "close"])
@pytest.mark.parametrize("then", ["write", "close"])
def test_a_writer_whose_sink_failed_seals_nothing_more(fails_in: str, then: str) -> None:
    """A sink that raised (a full disk, a broken pipe) leaves the writer refusing: sealing the same chunk again would
    reuse its nonce under the same content key, and close would return a hash over data that was never sealed."""
    key = keypair()
    header = evidence.Header(engagement=ENGAGEMENT, kind="evidence")
    sent: list[bytes] = []

    def sink(part: bytes) -> None:
        sent.append(bytes(part))
        if len(sent) == 2:
            raise OSError(28, "No space left on device")

    writer = evidence.Writer(key.public_key(), header, sink)
    data = bytes(evidence.CHUNK + 1) if fails_in == "write" else b"short"
    with pytest.raises(OSError, match="No space"):
        writer.write(data)
        writer.close()
    assert len(sent) == 2
    with pytest.raises(evidence.EvidenceError, match="failed"):
        if then == "write":
            writer.write(b"more")
        else:
            writer.close()
    with pytest.raises(evidence.EvidenceError, match="failed"):
        writer.close()
    # The sink saw the header and the one chunk it refused, and no second ciphertext.
    assert len(sent) == 2


def test_an_x25519_object_opens_with_the_engagement_key() -> None:
    key = keypair()
    header = evidence.Header(engagement=ENGAGEMENT, kind="raw")
    data = b"a raw reply\n" + CANARY
    digest = hashlib.sha256(data).hexdigest()
    hybrid = evidence.seal(key.public_key(), header, data)
    alone = evidence.seal(key.public_key(), header, data, suite=evidence.X25519)

    assert len(hybrid) - len(alone) == 1088  # the ML-KEM-768 ciphertext
    assert evidence.open_(key, alone, header, digest) == data
    assert evidence.open_(evidence.PrivateKey(x25519=key.x25519), alone, header, digest) == data
    with pytest.raises(evidence.EvidenceError, match="no ML-KEM-768 part"):
        evidence.open_(evidence.PrivateKey(x25519=key.x25519), hybrid, header, digest)
    with pytest.raises(evidence.EvidenceError, match="no ML-KEM-768 part"):
        evidence.seal(evidence.PublicKey(x25519=key.x25519.public_key()), header, data)


def test_a_name_is_keyed_by_the_engagement_name_key() -> None:
    digest = hashlib.sha256(CANARY).hexdigest()
    one, two = bytes(range(32)), bytes(range(1, 33))
    name = evidence.name(one, "evidence", digest)

    assert len(name) == 64 and name == evidence.name(one, "evidence", digest)
    assert name not in (digest, evidence.name(two, "evidence", digest), evidence.name(one, "run", digest))
    with pytest.raises(evidence.EvidenceError, match="32 bytes"):
        evidence.name(b"short", "evidence", digest)
    with pytest.raises(evidence.EvidenceError, match="SHA-256"):
        evidence.name(one, "evidence", "not-a-hash")


@pytest.mark.parametrize(("engagement", "kind"), [("", "evidence"), ("../up", "evidence"), (ENGAGEMENT, ""),
                                                   (ENGAGEMENT, "Run Record"), ("x" * 129, "evidence")])
def test_a_header_names_a_safe_engagement_and_kind(engagement: str, kind: str) -> None:
    with pytest.raises(evidence.EvidenceError):
        evidence.Header(engagement=engagement, kind=kind)


# `knight evidence record-check` seals a process check the operator filled in, the
# written stand-in for a profile step Knight never runs against people, and writes one audit chain entry naming its
# template and its hash. Each test below failed before: there was no record-check command and no processcheck module.

ROOT = Path(__file__).resolve().parents[1]
LAB_SCOPE = ROOT / "examples" / "scope" / "lab.yaml"
LAB = "lab-001"
HELPDESK = ROOT / "templates" / "process-check-helpdesk.md"


@pytest.fixture
def operator(tmp_path: Path) -> tuple[Path, Path, Path]:
    """The operator's key pair and the lab scope, signed by it."""
    import yaml

    from knight import scope

    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    path = tmp_path / f"{LAB}.yaml"
    path.write_text(yaml.safe_dump(yaml.safe_load(LAB_SCOPE.read_text())))
    scope.sign(path, private)
    return private, public, path


def answered(template: str) -> str:
    """The template with each blank below its rule answered and every line above the rule kept as it is."""
    head, rule, tail = template.partition("\n---\n")
    assert rule, "the template has no rule between its instructions and its answers"
    return head + rule + tail.replace("________", "answered")


def filled(tmp_path: Path, text: str | None = None) -> Path:
    """The help desk template with every blank answered, and the canary in one answer."""
    body = answered(HELPDESK.read_text(encoding="utf-8")) if text is None else text
    body = body.replace("**Engagement id:** answered", f"**Engagement id:** {LAB}")
    path = tmp_path / "helpdesk-filled.md"
    path.write_text(body.replace("answered", CANARY.decode(), 1), encoding="utf-8")
    return path


def record_check(operator: tuple[Path, Path, Path], file: Path, template: str = "helpdesk") -> int:
    from knight import cli, records

    code = cli.main(["evidence", "record-check", LAB, template, str(file), "--scope", str(operator[2]), "--pub", str(operator[1])])
    records.forget()
    return code


def checks(engagement: str = LAB) -> list[dict]:
    from knight import audit

    return [e for e in audit.read(engagement) if e["kind"] == "process_check"]


def test_a_filled_process_check_is_recorded_as_evidence_and_an_empty_one_is_refused(tmp_path, operator, capsys) -> None:
    import sealed

    from knight import records

    sealed.key(LAB)
    path = filled(tmp_path)
    assert record_check(operator, path) == 0
    [entry] = checks()
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert entry["data"]["evidence_sha256"] == digest
    assert f"at audit chain entry {entry['seq']}" in capsys.readouterr().out
    reader = records.open(LAB)
    assert reader.evidence_digest(entry["data"], "process check") == digest
    card = sealed.key(LAB)
    blob = records.evidence_path(LAB, card.name_key, digest).read_bytes()
    assert CANARY not in blob
    assert reader._open(blob, records.EVIDENCE, digest) == path.read_bytes()

    first_line = HELPDESK.read_text(encoding="utf-8").splitlines()[0]
    for body, why in [("", "is empty"), ("  \n\n", "is empty"), ("\ufeff", "is empty"), ("\ufeff\ufeff \n", "is empty"),
                      (HELPDESK.read_text(encoding="utf-8"), "is not filled in"),
                      (first_line + "\n\nOnly one answer: yes\nAnother: ____\n", "is not filled in"),
                      ("# Cleanup attestation\n\nall answered\n", "is not the helpdesk process check")]:
        empty = tmp_path / "check.md"
        empty.write_text(body, encoding="utf-8")
        assert record_check(operator, empty) == 2
        assert why in capsys.readouterr().err
    assert record_check(operator, path, template="no-such-template") == 2
    assert "helpdesk" in capsys.readouterr().err
    assert len(checks()) == 1


def test_the_entry_quotes_nothing_of_the_file_but_its_hash_and_template_id(tmp_path, operator) -> None:
    import sealed

    from knight import audit

    sealed.key(LAB)
    path = filled(tmp_path)
    assert record_check(operator, path) == 0
    [entry] = checks()
    assert entry["data"] == {"template": "helpdesk", "evidence_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    chain = audit.chain_path(LAB).read_bytes()
    assert CANARY not in chain and b"answered" not in chain and b"help desk lead" not in chain


def test_the_entrys_hash_is_the_stored_blobs(tmp_path, operator, monkeypatch) -> None:
    import sealed

    from knight import records

    sealed.key(LAB)
    seen: list[bytes] = []
    returned = hashlib.sha256(b"the hash the store returned").hexdigest()

    def store(engagement, chunks):
        seen.append(b"".join(chunks))
        return returned

    # The entry names the hash the store returned for the bytes it kept, never one taken of another buffer: a store
    # that answers a hash of its own shows which one the entry holds.
    monkeypatch.setattr(records, "store_stream", store)
    path = filled(tmp_path)
    assert record_check(operator, path) == 0
    [entry] = checks()
    assert entry["data"]["evidence_sha256"] == returned
    assert seen == [path.read_bytes()]


def test_a_store_that_raises_leaves_no_entry(tmp_path, operator, monkeypatch, capsys) -> None:
    import sealed

    from knight import records

    sealed.key(LAB)

    def broken(engagement, chunks):
        raise records.RecordError("the evidence folder could not be written")

    monkeypatch.setattr(records, "store_stream", broken)
    assert record_check(operator, filled(tmp_path)) == 2
    assert "could not be written" in capsys.readouterr().err
    assert checks() == []


def test_the_helpdesk_template_opens_with_the_title_the_command_holds_it_to() -> None:
    from knight import processcheck

    assert HELPDESK.read_text(encoding="utf-8").splitlines()[0] == processcheck.TEMPLATES["helpdesk"]
    assert "________" in HELPDESK.read_text(encoding="utf-8")


def test_the_helpdesk_template_has_no_blank_above_its_rule() -> None:
    # A blank in the instructions would be refused as unfilled however the operator answered.
    head, _, _ = HELPDESK.read_text(encoding="utf-8").partition("\n---\n")
    from knight import processcheck

    assert not processcheck.BLANK.search(head)


def test_a_check_recorded_under_another_engagements_scope_is_refused_and_writes_nothing(tmp_path, operator, capsys) -> None:
    import sealed

    from knight import audit, cli

    sealed.key("other-001")
    code = cli.main(["evidence", "record-check", "other-001", "helpdesk", str(filled(tmp_path)), "--scope", str(operator[2]), "--pub", str(operator[1])])
    assert code == 2
    assert "not 'other-001'" in capsys.readouterr().err
    assert [e for e in audit.read("other-001") if e["kind"] == "process_check"] == []


def test_the_file_is_opened_once_and_a_link_a_pipe_or_a_folder_is_refused(tmp_path, operator, monkeypatch, capsys) -> None:
    import os

    import sealed

    sealed.key(LAB)
    path = filled(tmp_path)
    opened: list[str] = []
    real = os.open

    def counting(name, *args, **kwargs):
        if str(name) == str(path):
            opened.append(str(name))
        return real(name, *args, **kwargs)

    monkeypatch.setattr(os, "open", counting)
    assert record_check(operator, path) == 0
    # Only os.open is put back: undo() would also drop conftest's private home.
    monkeypatch.setattr(os, "open", real)
    assert opened == [str(path)]

    link = tmp_path / "link.md"
    link.symlink_to(path)
    pipe = tmp_path / "pipe.md"
    os.mkfifo(pipe)
    folder = tmp_path / "folder.md"
    folder.mkdir()
    for other in (link, pipe, folder):
        assert record_check(operator, other) == 2
        assert "is not a regular file" in capsys.readouterr().err
    assert len(checks()) == 1


def test_a_check_for_a_closed_engagement_is_refused_and_writes_nothing(tmp_path, operator, capsys) -> None:
    import sealed

    from knight import audit

    sealed.key(LAB)
    marker = audit.closed_path(LAB)
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("closed\n")
    assert record_check(operator, filled(tmp_path)) == 2
    assert "closed" in capsys.readouterr().err
    assert checks() == []


def test_a_title_alone_or_the_template_with_its_blanks_deleted_is_refused(tmp_path, operator, capsys) -> None:
    # Only the first line and the blanks were read, so a file holding the
    # title alone, or the template with every blank deleted, was sealed as a filled check.
    import sealed

    sealed.key(LAB)
    template = HELPDESK.read_text(encoding="utf-8")
    head, rule, tail = template.partition("\n---\n")
    dropped = answered(template).replace("**Tester:** answered\n", "")
    for body, why in [(template.splitlines()[0] + "\n", "has no '**Engagement id:**'"),
                      (head + rule + tail.replace(" ________", "").replace("________", ""), "has no answer to"),
                      (head + rule + tail.replace("________", "   "), "has no answer to"),
                      (dropped, "has no '**Tester:**'"),
                      (answered(template).replace("**Engagement id:** answered\n**Tester:** answered",
                                                  "**Tester:** answered\n**Engagement id:** answered"), "has no '**Tester:**'"),
                      (answered(template).replace("**Engagement id:** answered", "**Engagement id:** **Tester:**"), "has no answer to"),
                      *[(head + rule + tail.replace("________", hollow), "has no answer to")
                        for hollow in (".", "___", "****", "<!-- -->", "<!-- x", "\u200b", "- ")]]:
        check = tmp_path / "check.md"
        check.write_text(body, encoding="utf-8")
        assert record_check(operator, check) == 2
        assert why in capsys.readouterr().err
    assert checks() == []


def test_an_answer_under_its_prompt_or_with_curly_apostrophes_is_taken(tmp_path, operator) -> None:
    import sealed

    sealed.key(LAB)
    body = answered(HELPDESK.read_text(encoding="utf-8"))
    body = body.replace("**Recommended changes:** answered", "**Recommended changes:**\n\n#1 rotate the PIN\n#2 call back")
    body = body.replace("employee's", "employee\u2019s")
    assert record_check(operator, filled(tmp_path, body)) == 0
    assert len(checks()) == 1


def test_the_prompts_the_command_holds_a_check_to_are_the_templates_own_in_order() -> None:
    from knight import processcheck

    _, _, tail = HELPDESK.read_text(encoding="utf-8").partition("\n---\n")
    prompts = tuple(line.rstrip().removesuffix("________").rstrip() for line in tail.splitlines() if "________" in line)
    assert processcheck.PROMPTS["helpdesk"] == prompts


def test_a_profile_can_name_every_template_and_no_shipped_profile_names_another() -> None:
    # Carried onto the tree that holds knight-actor/2: the id a profile's step names is the id the command takes, so a
    # step stood in for by a check nobody can fill in is red here.
    import yaml

    from knight import actors, processcheck

    assert all(actors.PROCESS_CHECK.fullmatch(f"process_check:{name}") for name in processcheck.TEMPLATES)
    assert set(processcheck.TEMPLATES) == set(processcheck.PROMPTS) == {p.stem.removeprefix("process-check-") for p in (ROOT / "templates").glob("process-check-*.md")}
    for folder in (ROOT / "actors", ROOT / "tests" / "fixtures" / "actors"):
        for path in sorted(folder.glob("*.yaml")):
            for step in yaml.safe_load(path.read_text(encoding="utf-8")).get("steps") or []:
                name = str(step.get("substitute", "")) if isinstance(step, dict) else ""
                assert not name.startswith("process_check:") or name.removeprefix("process_check:") in processcheck.TEMPLATES, path.name


def test_the_words_on_a_process_check_call_no_built_format_planned() -> None:
    for name in ("src/knight/processcheck.py", "templates/process-check-helpdesk.md", "docs/concepts/red-team-methodology.md"):
        text = " ".join((ROOT / name).read_text(encoding="utf-8").split())
        assert "knight-actor/2" in text and "planned `knight-actor/2`" not in text, name


def test_the_data_map_says_that_a_sealed_check_names_people() -> None:
    from knight import datamap

    [row] = [row for row in datamap.ROWS if row.id == "sealed-evidence"]
    assert "filled process checks, which name the people interviewed" in row.holds


# --- the process check: whose check it is, what an answer is, and what a refusal leaves behind ---


def body(eng: str) -> str:
    return answered(HELPDESK.read_text(encoding="utf-8")).replace("**Engagement id:** answered", f"**Engagement id:** {eng}")


def written(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "c.md"
    path.write_text(text, encoding="utf-8")
    return path


def sealed_files() -> list[Path]:
    from knight import records

    folder = records.engagement_dir(LAB) / "evidence"
    return list(folder.iterdir()) if folder.is_dir() else []


@pytest.mark.parametrize("said", [LAB, f"`{LAB}`", f"**{LAB}**", f"\n\n{LAB}\n", f"\u00a0{LAB}\u00a0"])
def test_a_check_filled_in_for_its_own_engagement_is_sealed(tmp_path, operator, said) -> None:
    import sealed

    sealed.key(LAB)
    assert record_check(operator, written(tmp_path, body(said))) == 0
    assert len(checks()) == len(sealed_files()) == 1


@pytest.mark.parametrize("said", ["other-client-007", "lab-0011", "lab-00", "LAB-001", f"{LAB} other-client-007", f"other-client-007\n{LAB}", f"not {LAB}"])
def test_another_engagements_check_is_refused(tmp_path, operator, capsys, said) -> None:
    # Failed before: the command held the scope to the engagement and never the form, so one client's filled check was
    # sealed as another client's evidence.
    import sealed

    sealed.key(LAB)
    assert record_check(operator, written(tmp_path, body(said))) == 2 and checks() == [] and sealed_files() == []
    err = capsys.readouterr().err
    assert "is filled in for another engagement" in err and "other-client" not in err  # and it never says whose


@pytest.mark.parametrize("before", ["", "> "])
def test_a_second_form_behind_the_first_is_refused_whosever_it_is(tmp_path, operator, capsys, before) -> None:
    import sealed

    sealed.key(LAB)
    second = "".join(before + line + "\n" for line in body("other-client-007").splitlines())
    assert record_check(operator, written(tmp_path, body(LAB) + "\n" + second)) == 2 and checks() == [] and sealed_files() == []
    err = capsys.readouterr().err
    assert "holds more than one process check" in err and "other-client" not in err


def test_every_template_asks_for_the_engagement_first() -> None:
    from knight import processcheck

    assert {prompts[0] for prompts in processcheck.PROMPTS.values()} == {processcheck.ENGAGEMENT}


@pytest.mark.parametrize("word", ["&nbsp;", "<br>", "TBD", "TODO", "[answer]", "&#160;", "<br/>&nbsp;<b></b>", "**tbd.**", "`[name and title]`"])
def test_a_filler_is_no_answer(tmp_path, operator, capsys, word) -> None:
    import sealed

    sealed.key(LAB)
    assert record_check(operator, written(tmp_path, body(LAB).replace("answered", word))) == 2 and checks() == []
    assert "has no answer to '**Tester:**'" in capsys.readouterr().err


@pytest.mark.parametrize("word", ["No", "n/a", "TBD by the vendor, line 4", "[annex 2] says yes", "&Eacute;", "a < b", "<https://example.com/desk>"])
def test_a_short_or_marked_up_answer_is_still_one(tmp_path, operator, word) -> None:
    import sealed

    sealed.key(LAB)
    assert record_check(operator, written(tmp_path, body(LAB).replace("answered", word))) == 0


def test_a_refused_check_leaves_nothing_sealed(tmp_path, operator) -> None:
    import sealed

    from knight import audit

    sealed.key(LAB)
    audit.append(LAB, "scope", {"x": 1})
    chain = audit.chain_path(LAB)
    chain.write_bytes(chain.read_bytes().replace(b'"x":1', b'"x":2').replace(b'"x": 1', b'"x": 2'))
    assert record_check(operator, written(tmp_path, body(LAB))) == 2
    assert sealed_files() == []


@pytest.mark.parametrize("marked", [True, False])
def test_a_closed_engagement_takes_no_sealed_check_with_or_without_its_marker(tmp_path, operator, capsys, marked) -> None:
    import sealed

    from knight import audit

    sealed.key(LAB)
    if marked:
        marker = audit.closed_path(LAB)
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("closed\n")
    else:
        audit.append(LAB, audit.CLOSED, {})
    assert record_check(operator, written(tmp_path, body(LAB))) == 2
    assert "closed" in capsys.readouterr().err and sealed_files() == []


def test_the_command_says_that_plans_are_stale(tmp_path, operator, capsys) -> None:
    import sealed

    sealed.key(LAB)
    assert record_check(operator, written(tmp_path, body(LAB))) == 0
    assert "plans recorded before this entry are stale; plan again" in capsys.readouterr().out


def test_the_pages_say_when_to_record_a_check_that_no_command_gives_it_back_and_which_rules_plan_a_group() -> None:
    def text(name: str) -> str:
        return " ".join((ROOT / name).read_text(encoding="utf-8").split())

    template = text("templates/process-check-helpdesk.md")
    assert "Record it before the plan is signed" in template and "No command gives a sealed check back" in template
    assert "No command gives a sealed check back" in text("docs/engineering/known-gaps.md")
    page = text("docs/concepts/red-team-methodology.md")
    assert "`knight plan --emulate <actor>` plans it, with `--rules actor-1` for a file in format `knight-actor/2`" in page
    assert "is filled in for another engagement" in page


# --- a piece of another client's form behind the right one ---------
# Each case was sealed before: the command looked for a second engagement question alone, spelled as the template spells it.


def form_refused(tmp_path: Path, text: str, eng: str = LAB) -> bool:
    from knight import processcheck

    try:
        processcheck._checked(eng, "helpdesk", written(tmp_path, text))
    except processcheck.ProcessCheckError as exc:
        assert "other-client" not in str(exc)
        return True
    return False


def test_the_right_form_alone_is_not_refused(tmp_path) -> None:
    assert not form_refused(tmp_path, body(LAB))


@pytest.mark.parametrize("cut", ["**Tester:**", "1. How does the help desk", "**Gaps found"])
def test_a_piece_of_a_second_form_behind_the_first_is_refused(tmp_path, cut) -> None:
    lines = body("other-client-007").splitlines()
    piece = "\n".join(lines[next(n for n, line in enumerate(lines) if line.startswith(cut)):])
    assert form_refused(tmp_path, body(LAB) + "\n" + piece)


@pytest.mark.parametrize("line", ["Engagement id:", "**Engagement ID:**", "**Engagement\u00a0id:**", "__Engagement id:__", "**Engagement id**:"])
def test_a_second_whole_form_whose_id_line_an_editor_changed_is_refused(tmp_path, line) -> None:
    assert form_refused(tmp_path, body(LAB) + "\n" + body("other-client-007").replace("**Engagement id:**", line))


def test_a_question_answered_twice_is_refused(tmp_path) -> None:
    assert form_refused(tmp_path, body(LAB).replace("**Tester:** answered", "**Tester:** answered\n**Tester:** the other client's", 1))


# --- the id's own answer ------------------------------------


@pytest.mark.parametrize("said", [f"{LAB}\n## other-client-007", f"{LAB} <!-- other-client-007 -->", f"{LAB}\n---\nother-client-007",
                                  f"{LAB} <br other-client-007>", f"{LAB} <!-- the lab -->", f"<!-- {LAB} -->{LAB}"])
def test_nothing_stands_beside_the_right_id_shown_or_hidden(tmp_path, said) -> None:
    # Sealed before: a comment, a tag, a heading and a rule each ended or left the answer the id was compared with.
    assert form_refused(tmp_path, body(said))


@pytest.mark.parametrize("eng", ["tbd", "ToDo", "acme____1", "_acme_", "a.b-c"])
def test_every_id_knight_takes_can_be_written(tmp_path, eng) -> None:
    # Refused before, as a filler or as a blank, with no way to write the form for such an engagement.
    assert not form_refused(tmp_path, body(eng), eng)
    assert form_refused(tmp_path, body("other-client-007"), eng)


def test_an_id_that_looks_like_a_filler_or_a_blank_excuses_no_other_answer(tmp_path) -> None:
    for eng, word in (("tbd", "tbd"), ("acme____1", "____"), ("acme____1", "acme____1")):
        assert form_refused(tmp_path, body(eng).replace("**Tester:** answered", f"**Tester:** {word}", 1), eng)
    template = HELPDESK.read_text(encoding="utf-8")
    assert form_refused(tmp_path, body("________"), "________") and form_refused(tmp_path, template, "________")


def test_the_page_says_what_the_comparison_cannot_see() -> None:
    row = " ".join((ROOT / "docs/engineering/known-gaps.md").read_text(encoding="utf-8").split())
    assert ("cannot tell whether an answer is true, nor whose the rest of the form is: it compares the engagement id alone, so another "
            "client's answers pasted in without a question of the form are sealed with it.") in row
