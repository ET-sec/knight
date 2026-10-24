"""The parity fixtures are rewritten only on purpose, only off CI, and in the layout they already have (tests/parity.py)."""

import json

import pytest

import parity

# The committed fixtures, read before any test points parity at a temporary folder.
COMMITTED = parity.FIXTURES


@pytest.fixture
def fixtures(tmp_path, monkeypatch):
    monkeypatch.setattr(parity, "FIXTURES", tmp_path)
    monkeypatch.delenv(parity.WRITE, raising=False)
    monkeypatch.delenv("CI", raising=False)
    return tmp_path


def test_the_writer_reproduces_every_committed_fixture_byte_for_byte(fixtures, monkeypatch):
    # Regenerating a fixture must show, in its diff, only what the change changed: same indent, key order and ending.
    monkeypatch.setenv(parity.WRITE, "1")
    committed = sorted(COMMITTED.glob("*.json"))
    assert [p.name for p in committed] == ["osint.json", "run.json"]
    for path in committed:
        text = path.read_text(encoding="utf-8")
        parity.write(path.stem, json.loads(text))
        assert (fixtures / path.name).read_text(encoding="utf-8") == text


def test_check_writes_in_place_of_comparing_only_when_asked(fixtures, monkeypatch):
    # Without the variable a missing or different fixture fails the test; with it, check writes and the next run compares.
    with pytest.raises(FileNotFoundError):
        parity.check("x", {"a": [1, 2]})
    monkeypatch.setenv(parity.WRITE, "1")
    parity.check("x", {"a": (1, 2)})
    assert (fixtures / "x.json").read_text(encoding="utf-8") == '{\n "a": [\n  1,\n  2\n ]\n}\n'
    monkeypatch.delenv(parity.WRITE)
    parity.check("x", {"a": [1, 2]})
    with pytest.raises(AssertionError):
        parity.check("x", {"a": [2, 1]})


def test_the_writer_refuses_to_run_under_ci(fixtures, monkeypatch):
    # CI checks the fixtures; a run that rewrote them first would pass whatever the code did.
    monkeypatch.setenv(parity.WRITE, "1")
    monkeypatch.setenv("CI", "true")
    with pytest.raises(AssertionError, match="refused while CI is set"):
        parity.check("x", {"a": 1})
    assert not (fixtures / "x.json").exists()


def test_the_writer_never_runs_without_the_variable(fixtures):
    # A test that called write by mistake would otherwise rewrite a fixture on every run and always pass.
    with pytest.raises(AssertionError, match="runs only with KNIGHT_PARITY_WRITE=1"):
        parity.write("x", {"a": 1})
    assert not (fixtures / "x.json").exists()
