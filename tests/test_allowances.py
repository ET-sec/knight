"""The allowance register: every place Knight still accepts a classical-only algorithm, and a door that fails closed.

Each test marked as failing before the register existed did so because knight.allowances did not exist: no place
in Knight wrote down where a classical-only algorithm is still accepted.
"""

import ast
import dataclasses
import re
import typing
from pathlib import Path

import pytest
import yaml

from knight import allowances

ROOT = Path(__file__).resolve().parents[1]

IDS = [
    "t1-01-evidence-suite-2",
    "t1-02-keystore-suite",
    "t1-03-records-follow-card",
    "t1-16-passkey-algorithms",
    "t1-17-authenticator-request",
    "t1-18-client-cosign",
    "t1-21-upstream-signatures",
    "t1-22-bundle-witness",
    "t1-23-signer-format-1",
    "t2-01-egress-tool-side",
    "t2-06-lima-ssh",
    "t3-01-egress-upstream",
    "t3-02-replay",
    "t3-03-agent-probe",
    "t3-04-zap",
    "t3-05-lab-target",
    "t3-06-broker-source",
    "t3-07-osint-fetch",
    "t3-08-chosen-hosts",
    "t3-08-rdap",
    "t3-08-owner-server",
    "t3-08-dead-mans-switch",
    "t3-09-dnssec",
    "t3-10-model-provider",
    "t3-11-opa-download",
    "t3-12-imagescan-fetch",
    "t3-13-repository-scripts",
]


def test_the_register_prints_and_holds_exactly_these_ids(capsys):
    # Failing before the register existed. A new row or a closed one is a change to this list, made on purpose.
    with capsys.disabled():
        print("\n" + allowances.table())
    assert [row.id for row in allowances.ROWS] == IDS
    assert all(allowances.is_open(i) for i in IDS)
    assert all(f"\n{i}\n" in "\n" + allowances.table() + "\n" for i in IDS)


@pytest.mark.parametrize("unknown", ["t1-05", "t1-04", "T1-05-OPERATOR-KEY", "t1-05-operator-key ", "", "t9-99-nothing", None, 5, ("t1-05-operator-key",)])
def test_an_unknown_id_is_refused(unknown):
    # Failing before the register existed. A site asking for an id the register does not hold gets the door closed.
    assert allowances.is_open(unknown) is False
    with pytest.raises(allowances.AllowanceClosed):
        allowances.require(unknown)


def test_removing_a_row_closes_its_door():
    # A pair of lookups built by the factory over a table without the row: no rebinding of the module's table, and no
    # table handed to the module's own lookups, which take the id alone.
    held = allowances.require("t1-22-bundle-witness")
    assert held.where == (("src/knight/bundle.py", "witness"), ("checker/knight_check.py", "check_witness"))
    is_open, require = allowances._lookups({k: v for k, v in allowances._BY_ID.items() if k != "t1-22-bundle-witness"})
    assert not is_open("t1-22-bundle-witness")
    with pytest.raises(allowances.AllowanceClosed, match="t1-22-bundle-witness"):
        require("t1-22-bundle-witness")
    assert is_open("t1-23-signer-format-1") and allowances.is_open("t1-22-bundle-witness")


def test_the_lookups_take_the_id_alone():
    # Failing before Row 6b: the table was a second parameter, so a caller could hand its own
    # (`require("x", {"x": row})`) and open a door the register does not hold.
    import inspect

    row = allowances.ROWS[0]
    for lookup in (allowances.is_open, allowances.require):
        assert list(inspect.signature(lookup).parameters) == ["allowance_id"]
        with pytest.raises(TypeError):
            lookup("t9-99-open", {"t9-99-open": row})
        with pytest.raises(TypeError):
            lookup("t9-99-open", _held={"t9-99-open": row})


def test_rebinding_the_register_opens_and_closes_nothing(monkeypatch):
    # It failed before its fix: is_open and require read the module global at call time, so rebinding it
    # opened a door (or closed one). They hold the table bound when they were defined.
    row = allowances.ROWS[0]
    monkeypatch.setattr(allowances, "_BY_ID", {**allowances._BY_ID, "t9-99-open": row})
    assert not allowances.is_open("t9-99-open")
    with pytest.raises(allowances.AllowanceClosed):
        allowances.require("t9-99-open")
    monkeypatch.setattr(allowances, "_BY_ID", {})
    assert allowances.is_open(row.id) and allowances.require(row.id) is row


def test_the_rows_are_frozen_and_every_annotation_resolves():
    # Mutation survivors: frozen=True, and an import used only in annotations.
    with pytest.raises(dataclasses.FrozenInstanceError):
        allowances.ROWS[0].id = "t9-99"  # type: ignore[misc]
    typing.get_type_hints(allowances)
    for function in (allowances.is_open, allowances.require, allowances.table):
        typing.get_type_hints(function)


def test_every_row_is_whole_and_speaks_in_closed_words():
    assert len(set(IDS)) == len(IDS)
    for row in allowances.ROWS:
        assert re.fullmatch(r"t[123]-\d\d-[a-z0-9]+(-[a-z0-9]+)*", row.id), row.id
        assert row.where and row.accepts and row.why_open and row.closes_with, row.id
        assert set(row.accepts) <= set(allowances.ACCEPTS), row.id
        assert len(set(row.accepts)) == len(row.accepts), row.id


def test_the_inventory_is_whole():
    # Each inventory row of the plan's section 1 (tier 1 rows 1 to 22 and the signer's format 1, tier 2 rows 1 to 7,
    # tier 3 rows 1 to 13) is an allowance or is named as none, never both. Only t3-08 is split, into four.
    expected = {f"t1-{n:02}" for n in range(1, 24)} | {f"t2-{n:02}" for n in range(1, 8)} | {f"t3-{n:02}" for n in range(1, 14)}
    numbered = [row.id[:5] for row in allowances.ROWS]
    assert sorted(n for n in set(numbered) if numbered.count(n) > 1) == ["t3-08"] and numbered.count("t3-08") == 4
    assert not set(numbered) & set(allowances.NOT_ALLOWANCES)
    assert set(numbered) | set(allowances.NOT_ALLOWANCES) == expected
    assert all(allowances.NOT_ALLOWANCES.values())


# The closed rows: each site signs and verifies through the pair, and what still reads Ed25519 alone is history,
# read under t1-23 alone.
CLOSED_BY_W2 = ("t1-05", "t1-07", "t1-08", "t1-09", "t1-10", "t1-11", "t1-12", "t1-14", "t1-15")


def test_the_rows_w2_closed_say_so_and_what_reads_format_1_is_t1_23():
    # Failing before W2's last part: these rows stood open while their sites already signed through the pair.
    for closed in CLOSED_BY_W2:
        reason = allowances.NOT_ALLOWANCES[closed]
        assert reason.startswith("closed: ") and "through the pair" in reason, closed
    assert "t1-23" in allowances.NOT_ALLOWANCES["t1-09"] and "t1-23" in allowances.NOT_ALLOWANCES["t1-15"]
    history = allowances.require("t1-23-signer-format-1")
    assert "before the signer_pair entry" in history.why_open and "knight plan --check" in history.why_open
    # History counts only before a signer_pair entry that says history true, and the upgrade's lone
    # Ed25519 load is named.
    assert "history true" in history.why_open and "scope.upgrade_key" in history.why_open
    # The closed rows that name the history say history true too, and t1-23 names the upgrade's own
    # reading of a chain with no signer_pair entry as history.
    assert "says history true" in allowances.NOT_ALLOWANCES["t1-09"]
    assert "audit.hold_under" in history.why_open


def test_the_row_w3_closed_says_so_and_its_door_is_shut():
    # Failed before: t1-13-report stood open while signer_holds matched a digest of the Ed25519 value alone.
    assert allowances.NOT_ALLOWANCES["t1-13"] == "closed: audit.signer_holds hashes the pair's whole document"
    assert not allowances.is_open("t1-13-report")
    with pytest.raises(allowances.AllowanceClosed):
        allowances.require("t1-13-report")


def test_the_bundles_one_classical_signature_is_the_clients_witness():
    # Failing before the fix: t1-22-bundle stood open for the operator's manifest signature, Ed25519 alone. The
    # bundle is signed by the pair now, and the row narrows to the witness, which the client signs with an OpenSSH
    # key.
    row = allowances.require("t1-22-bundle-witness")
    assert row.accepts == ("ed25519",)
    assert "OpenSSH has no post-quantum signature key" in row.why_open and "ssh-ed25519" in row.closes_with
    assert not allowances.is_open("t1-22-bundle")
    assert not hasattr(allowances, "_OPERATOR_SIGNATURE_WHY") and not hasattr(allowances, "_SITES_MOVE")


# Each row's places and accepted words, written out by hand: a row that names less than the code accepts
# or a symbol that moved fails here, not only a renumbered row.
TLS = ("tls-1.2", "classical-tls-group", "classical-certificate")
OPERATOR = ("ed25519",)
PLACES = {
    "t1-01-evidence-suite-2": ({("src/knight/evidence.py", s) for s in ("X25519", "SUITE_NAMES", "_KEMS", "Writer", "seal", "_read_header", "open_")}, ("x25519-alone",)),
    "t1-02-keystore-suite": ({("src/knight/keystore.py", s) for s in ("create", "_keys", "WriterCard", "_decode_card", "_anchor", "_writer_card", "USES")}, ("x25519-alone",)),
    "t1-03-records-follow-card": ({("src/knight/records.py", s) for s in ("_seal", "store_stream", "stage_stream")}, ("x25519-alone",)),
    "t1-16-passkey-algorithms": ({("src/knight/passkey.py", s) for s in ("ALGORITHMS", "cose_key", "_check_signature", "verify_registration")}, ("ecdsa-p256", "rsa", "ed25519", "classical-certificate")),
    "t1-17-authenticator-request": ({("src/knight/authenticator.py", "creation_options")}, ("ecdsa-p256", "ed25519", "rsa")),
    "t1-18-client-cosign": ({("src/knight/authorize.py", s) for s in ("COSIGN_KEY_TYPES", "COSIGN_RSA_MIN_BITS", "cosign_keys", "ssh_verify")}, ("ed25519", "ecdsa-p256", "rsa")),
    "t1-21-upstream-signatures": ({("src/knight/supply.py", "verify_openpgp"), ("src/knight/supply.py", "verify_openpgp_list"), ("src/knight/supply.py", "GOSUMDB")}, ("upstream-signature", "ed25519")),
    "t1-22-bundle-witness": ({("src/knight/bundle.py", "witness"), ("checker/knight_check.py", "check_witness")}, OPERATOR),
    # Every place that reads format 1 history is named, as well as the verifier itself; K2 adds the checker's.
    "t1-23-signer-format-1": ({("src/knight/signer.py", "verify_classical"), ("src/knight/audit.py", "statement_signed"),
                               ("src/knight/plan.py", "_scope_signature_problem"), ("src/knight/audit.py", "signed_value"),
                               ("checker/knight_check.py", "history_signed")}, OPERATOR),
    # The TLS 1.3 floor closed TLS 1.2 on Knight's own link to the proxy and to the hosts it chooses.
    "t2-01-egress-tool-side": ({("sandbox/egress/serve.py", "server_context"), ("src/knight/egress.py", "Authority.make"), ("src/knight/egress.py", "Authority._sign")}, ("classical-tls-group", "ecdsa-p256", "classical-certificate")),
    "t2-06-lima-ssh": ({("sandbox/vm/knight-re.yaml", "ssh"), ("sandbox/vm/knight-net.yaml", "ssh")}, ("classical-ssh",)),
    "t3-01-egress-upstream": ({("sandbox/egress/serve.py", "upstream_context")}, TLS),
    "t3-02-replay": ({("containers/replay/replay.py", "tls_context")}, TLS),
    "t3-03-agent-probe": ({("containers/agent-probe/probe.py", "tls_context")}, TLS),
    "t3-04-zap": ({("containers/zap/baseline.py", "tls_context")}, TLS),
    "t3-05-lab-target": ({("src/knight/lab.py", "make_pair"), ("lab/lure/server.py", "tls_context")}, ("tls-1.2", "classical-tls-group", "ecdsa-p256", "classical-certificate")),
    "t3-06-broker-source": ({("sandbox/broker/serve.py", "tls_context")}, TLS),
    "t3-07-osint-fetch": ({("containers/osint/fetch.py", "main")}, TLS),
    # t3-08 split: the hosts Knight chooses, then the three far ends it does not.
    "t3-08-chosen-hosts": ({("src/knight/trust.py", "chosen_context"), ("src/knight/doh.py", "https_resolver"), ("src/knight/doh.py", "_Tracked"), ("src/knight/doh.py", "ask"), ("src/knight/supply.py", "_opener")}, ("classical-tls-group", "classical-certificate")),
    "t3-08-rdap": ({("src/knight/doh.py", "https"), ("src/knight/authorize.py", "rdap_owner")}, TLS),
    "t3-08-owner-server": ({("src/knight/doh.py", "https_at"), ("src/knight/authorize.py", "Prover._served"), ("src/knight/authorize.py", "Prover._well_known_file"), ("src/knight/authorize.py", "security_txt")}, TLS),
    "t3-08-dead-mans-switch": ({("src/knight/deadman.py", "https_sender")}, TLS),
    "t3-09-dnssec": ({("src/knight/doh.py", "_SUPPORTED"), ("src/knight/doh.py", "_SHA1")}, ("rsa", "ecdsa-p256", "ecdsa-p384", "ed25519", "ed448")),
    "t3-10-model-provider": ({("src/knight/providers.py", "send")}, TLS),
    "t3-11-opa-download": ({("src/knight/opa.py", "_fetch")}, TLS),
    "t3-12-imagescan-fetch": ({("src/knight/imagescan.py", "_download")}, TLS),
    "t3-13-repository-scripts": ({("scripts/check_images_arch.py", "http_fetch"), ("scripts/guard_checks.py", "Api")}, TLS),
}


def test_the_rows_on_the_tls_floor_say_what_it_left():
    # Where the register meets the TLS 1.3 floor: the chosen hosts' row names doh.https_resolver and no
    # longer accepts TLS 1.2, the egress tool side's neither, and the replay row says its proxied path needs TLS 1.3.
    chosen = allowances.require("t3-08-chosen-hosts")
    assert ("src/knight/doh.py", "https_resolver") in chosen.where and "tls-1.2" not in chosen.accepts
    assert "tls-1.2" not in allowances.require("t2-01-egress-tool-side").accepts
    replay = allowances.require("t3-02-replay")
    assert "tls-1.2" in replay.accepts and "through Knight's egress proxy needs TLS 1.3" in replay.why_open


def test_each_row_names_exactly_its_places_and_words():
    # Failing before the read's fixes: t1-09 left out the two readers, t1-14 the re-sign check, t3-08 the dead man's
    # switch sender, t3-09 P-384, and no row named the classical certificate that authenticates a link.
    assert set(PLACES) == set(IDS)
    for row in allowances.ROWS:
        where, accepts = PLACES[row.id]
        assert set(row.where) == where and len(row.where) == len(where), row.id
        assert set(row.accepts) == set(accepts), row.id


def _defined(path, root=ROOT):
    """The names a Python file defines at its top (functions, classes, assigned names) and its classes' methods as
    Class.method, or a YAML file's top-level keys."""
    text = (root / path).read_text(encoding="utf-8")
    if path.endswith((".yaml", ".yml")):
        return set(yaml.safe_load(text))
    names = set()
    for node in ast.parse(text).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
            if isinstance(node, ast.ClassDef):
                names.update(f"{node.name}.{sub.name}" for sub in node.body if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)))
        # An assigned name counts only for a constant (capitals, a leading underscore allowed). A function or method a row
        # names must be a def or a class, so an alias left behind after a move (`verify = _verify_v2`) is not found.
        elif isinstance(node, ast.Assign):
            names.update(t.id for t in node.targets if isinstance(t, ast.Name) and _constant(t.id))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and _constant(node.target.id):
            names.add(node.target.id)
    return names


def _constant(name):
    return name.lstrip("_").isupper()


def test_an_alias_left_behind_after_a_move_is_no_definition(tmp_path):
    # Row 6: the place lookup asks for a def or a class where a row names a function or a method.
    (tmp_path / "moved.py").write_text("def _verify_v2():\n    pass\n\n\nverify = _verify_v2\nLIMIT = 3\n_KEMS = {}\n")
    assert _defined("moved.py", tmp_path) == {"_verify_v2", "LIMIT", "_KEMS"}


def test_every_place_a_row_names_is_a_real_definition():
    # It failed before its fix: a word search let `urlopen`, `make` and `check_signed` stand, which a comment or
    # another class's method also matched. Each symbol is looked up as a definition.
    for row in allowances.ROWS:
        for file, symbol in row.where:
            assert symbol in _defined(file), f"{row.id}: {symbol} is not defined in {file}"


def test_the_register_cannot_be_changed_by_an_importer():
    # It failed before its fix: the tables were plain dicts, so `allowances._BY_ID[id] = row` opened a door.
    row = allowances.ROWS[0]
    for table, key, value in ((allowances._BY_ID, "t9-99-open", row), (allowances.ACCEPTS, "anything", "x"),
                              (allowances.NOT_ALLOWANCES, "t9-99", "x")):
        with pytest.raises(TypeError):
            table[key] = value
        with pytest.raises(TypeError):
            del table[next(iter(table))]
    assert not allowances.is_open("t9-99-open")
    assert isinstance(allowances.ROWS, tuple) and all(isinstance(r.where, tuple) for r in allowances.ROWS)
