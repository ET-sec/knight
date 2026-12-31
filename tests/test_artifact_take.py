"""`knight artifact take`: the files a finished call took out of a package come into the engagement, each held to what the package may do."""

from __future__ import annotations

import hashlib
from typing import Any

import pytest
import reapieces
import sealed
from test_artifact import BINARY, ENGAGEMENT, ROW, SHA256, argv, binary, lab, signed_scope  # noqa: F401 - fixtures
from test_graph import plant
from test_rea_unpack import TRUE

from knight import artifacts, audit, cli, parse, records


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _called(package: str, held: list[bytes], name: str = "u1", status: str = "done", record: dict[str, Any] | None = None, **changed: Any) -> None:
    """A finished call that took `held` out of `package`, as the run loop is to leave it: its whole output sealed and its record in the chain."""
    output = reapieces.output(package, held, **changed)
    [said] = parse.rea_pieces_v1(output)
    records.store_evidence(ENGAGEMENT, output)
    call = {"engagement": ENGAGEMENT, "run_id": "r1", "lane": "re", "tool": "rea", "profile": "unpack", "subject_kind": "artifact", "artifact": package, "inputs": {"artifact": package}}
    plant({"call": call, "status": status, "evidence_sha256": _sha(output), "re_pieces": [{"artifact": package, **(record or said)}]}, name=f"{name}.json", engagement=ENGAGEMENT,
          status=status, lane="re", tool="rea", profile="unpack", artifact=package)


def _take(lab: Any, package: str = SHA256) -> int:  # noqa: F811
    return cli.main(["artifact", "take", package, "--scope", str(lab[0]), "--pub", str(lab[1])])


def _derived() -> list[dict[str, Any]]:
    return [entry["data"] for entry in audit.read(ENGAGEMENT) if entry["kind"] == "artifact_derived"]


@pytest.fixture
def package(lab: Any, binary: Any, capsys: Any) -> str:  # noqa: F811
    assert cli.main(argv(lab, binary)) == 0
    capsys.readouterr()
    return SHA256


def test_each_file_comes_in_sealed_with_the_package_as_its_parent(lab: Any, package: str, capsys: Any) -> None:  # noqa: F811
    _called(package, [TRUE, b"hello\n"])
    assert _take(lab) == 0
    assert [(row["sha256"], row["bytes"], row["author"], row["parent"]) for row in _derived()] == [(_sha(data), len(data), "tool", package) for data in (TRUE, b"hello\n")]
    reader = records.open(ENGAGEMENT).unlock()
    assert [artifacts.sealed_bytes(reader, _sha(data), 1 << 20) for data in (TRUE, b"hello\n")] == [TRUE, b"hello\n"]
    line = artifacts.proofs(ENGAGEMENT, _sha(TRUE))
    assert list(line) == [_sha(TRUE), package] and line[_sha(TRUE)]["kind"] == "derived" and line[package]["kind"] == "added"
    said = capsys.readouterr().out
    assert "2 files taken in from 1 finished calls, 0 were in the engagement already, 0 too large" in said and "did not reach" not in said and "hello" not in said


def test_taking_the_same_files_twice_writes_no_second_entry(lab: Any, package: str, capsys: Any) -> None:  # noqa: F811
    _called(package, [TRUE])
    assert _take(lab) == _take(lab) == 0 and len(_derived()) == 1
    assert "0 files taken in from 1 finished calls, 1 were in the engagement already" in capsys.readouterr().out


def test_a_package_that_holds_the_file_it_came_from_leaves_that_file_as_it_was(lab: Any, package: str) -> None:  # noqa: F811
    # An entry for the root would make it its own descendant, and the gate would refuse it and all that came from it for good.
    inner = b"a package that holds its own package"
    _called(package, [inner])
    assert _take(lab) == 0
    _called(_sha(inner), [BINARY, b"new"], name="u2")
    assert _take(lab, _sha(inner)) == 0
    assert [row["sha256"] for row in _derived()] == [_sha(inner), _sha(b"new")]
    assert artifacts.proofs(ENGAGEMENT, package)[package]["kind"] == "added" and list(artifacts.proofs(ENGAGEMENT, _sha(b"new"))) == [_sha(b"new"), _sha(inner), package]


def test_a_file_two_packages_hold_keeps_its_first_parent(lab: Any, package: str) -> None:  # noqa: F811
    # Two parents leave a file with none (artifacts._joined), so a library in two packages could never be looked at.
    _called(package, [b"one", b"two"])
    assert _take(lab) == 0
    _called(_sha(b"one"), [b"two", b"three"], name="u2")
    assert _take(lab, _sha(b"one")) == 0
    assert artifacts.proofs(ENGAGEMENT, _sha(b"two"))[_sha(b"two")]["parent"] == package and len(_derived()) == 3


def test_a_package_packed_deeper_than_knight_goes_is_refused(lab: Any, package: str, capsys: Any) -> None:  # noqa: F811
    at, depth = package, 1
    while depth < artifacts.MAX_LINEAGE:
        inner = f"level {depth}".encode()
        _called(at, [inner], name=f"d{depth}")
        assert _take(lab, at) == 0
        at, depth = _sha(inner), depth + 1
    _called(at, [b"one more"], name="last")
    before = len(_derived())
    assert _take(lab, at) != 0 and len(_derived()) == before == artifacts.MAX_LINEAGE - 1
    assert "Knight goes no deeper" in capsys.readouterr().err


def test_several_calls_are_taken_together_and_a_gap_between_them_is_said(lab: Any, package: str, capsys: Any) -> None:  # noqa: F811
    _called(package, [b"one"], files=3, next=1)
    _called(package, [b"three"], name="u2", files=3, begin=2)
    assert _take(lab) == 0
    said = capsys.readouterr().out
    assert "2 files taken in from 2 finished calls" in said and "The calls did not reach every file of the package" in said
    _called(package, [b"two"], name="u3", files=3, begin=1, next=2)
    assert _take(lab) == 0 and "did not reach" not in capsys.readouterr().out and len(_derived()) == 3


@pytest.mark.parametrize("how, words", [
    ({"status": "failed"}, "no finished call took files out of artifact"),
    ({"record": "another"}, "a call's record is not what its sealed output says"),
])
def test_nothing_comes_in_from_a_call_that_failed_or_whose_record_is_another(lab: Any, package: str, capsys: Any, how: dict[str, Any], words: str) -> None:  # noqa: F811
    if "record" in how:
        [other] = parse.rea_pieces_v1(reapieces.output(package, [b"other"]))
        how = {"record": other}
    _called(package, [TRUE], **how)
    assert _take(lab) != 0 and words in capsys.readouterr().err and _derived() == []


def test_a_seal_that_fails_at_the_last_file_leaves_no_entry(lab: Any, package: str, monkeypatch: Any) -> None:  # noqa: F811
    _called(package, [b"one", b"two", b"three"])
    real, asked = records.store_evidence, []

    def fails(engagement: str, data: bytes) -> Any:
        asked.append(data)
        if len(asked) == 3:
            raise OSError("no room")
        return real(engagement, data)

    monkeypatch.setattr(artifacts.records, "store_evidence", fails)
    assert _take(lab) != 0 and len(asked) == 3 and _derived() == []


@pytest.mark.parametrize("named", ["0" * 64, "nothex", SHA256.upper()])
def test_a_package_the_engagement_does_not_hold_is_refused(lab: Any, package: str, capsys: Any, named: str) -> None:  # noqa: F811
    _called(package, [TRUE])
    assert _take(lab, named) != 0 and _derived() == []
    said = capsys.readouterr().err
    assert "no entry of the engagement names artifact" in said or "a package is named by its SHA-256" in said


def test_a_file_the_scope_lists_itself_is_left_to_add_and_keeps_its_own_row(lab: Any, package: str, tmp_path: Any, capsys: Any) -> None:  # noqa: F811
    # A package chooses what it holds. Taken in, the listed file would have been held to the package's row for good, on a chain nobody can edit.
    own = b"a program the scope lists as well"
    signed = signed_scope(tmp_path, [ROW, {**ROW, "sha256": _sha(own), "name": "another"}], "both.yaml")
    _called(package, [own, b"new"])
    assert _take(signed) == 0 and [row["sha256"] for row in _derived()] == [_sha(b"new")]
    assert "1 are listed in the signed scope themselves and were left out: bring each in with knight artifact add." in capsys.readouterr().out
    path = tmp_path / "own.bin"
    path.write_bytes(own)
    assert cli.main(argv(signed, path)) == 0 and artifacts.proofs(ENGAGEMENT, _sha(own))[_sha(own)]["kind"] == "added"


def test_a_listed_file_that_is_there_already_is_told_as_held(lab: Any, package: str, capsys: Any) -> None:  # noqa: F811
    _called(package, [b"inner"])
    assert _take(lab) == 0
    _called(_sha(b"inner"), [BINARY], name="u2")
    capsys.readouterr()
    assert _take(lab, _sha(b"inner")) == 0
    said = capsys.readouterr().out
    assert "0 files taken in from 1 finished calls, 1 were in the engagement already" in said and "listed in the signed scope" not in said


def test_a_file_another_command_took_in_meanwhile_gets_no_second_parent(lab: Any, package: str, monkeypatch: Any, capsys: Any) -> None:  # noqa: F811
    # Two packages hold one file and are taken at once. Two parents leave a file with none, and then no call may ever read it.
    _called(package, [b"shared", b"alone"])
    real, before = audit.append, []

    def slow(engagement: str, kind: str, data: Any, **rest: Any) -> Any:
        if not before:
            before.append(real(engagement, artifacts.DERIVED, {**data, "parent": "0" * 64}))
        return real(engagement, kind, data, **rest)

    monkeypatch.setattr(artifacts.audit, "append", slow)
    assert _take(lab) == 0 and [(row["sha256"], row["parent"]) for row in _derived()] == [(_sha(b"shared"), "0" * 64), (_sha(b"alone"), package)]
    assert "1 files taken in from 1 finished calls, 1 were in the engagement already" in capsys.readouterr().out


def test_a_file_whose_sealed_copy_is_gone_is_sealed_again(lab: Any, package: str) -> None:  # noqa: F811
    _called(package, [TRUE])
    assert _take(lab) == 0
    sealed.evidence_file(ENGAGEMENT, _sha(TRUE)).unlink()
    assert _take(lab) == 0 and len(_derived()) == 1
    assert artifacts.sealed_bytes(records.open(ENGAGEMENT).unlock(), _sha(TRUE), 1 << 20) == TRUE
    assert "knight artifact take" in artifacts.SEAL_AGAIN


def _cut(package: str, held: list[bytes]) -> list[dict[str, Any]]:
    asked = reapieces.line(package, held)["asked"]
    return [{**row, "over": 1} if row["question"] == "extract_artifact" else row for row in asked]


def test_a_call_that_was_cut_never_makes_a_package_whole(lab: Any, package: str, capsys: Any) -> None:  # noqa: F811
    _called(package, [b"one"], asked=_cut(package, [b"one"]))
    assert _take(lab) == 0 and "did not reach every file of the package, or were cut before their end" in capsys.readouterr().out
    _called(package, [b"one", b"two"], name="u2")
    assert _take(lab) == 0 and "did not reach" not in capsys.readouterr().out


def test_one_file_too_large_counts_once_however_often_it_was_met(lab: Any, package: str, capsys: Any) -> None:  # noqa: F811
    for n in range(2):
        _called(package, [b"last"], name=f"u{n}", files=3, begin=1, large=1)
    assert _take(lab) == 0 and "1 too large to hand over" in capsys.readouterr().out
