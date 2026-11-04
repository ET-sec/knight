"""paths.replace_volatile: a small owner-only file swapped in whole with no drive flush, for state a crash may lose."""

from __future__ import annotations

import os
import stat

import pytest

from knight import paths


def _no_flush(*_args, **_kwargs):
    pytest.fail("replace_volatile flushed a file or a folder")


def _leftovers(folder, keep):
    return sorted(p.name for p in folder.iterdir() if p.name not in keep)


def test_replace_volatile_swaps_a_file_whole_and_owner_only(tmp_path):
    folder = paths.private_dir(tmp_path / "run" / "inflight")
    target = folder / "state.json"
    paths.replace_volatile(target, b"first")
    assert target.read_bytes() == b"first"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    before = target.stat().st_ino
    paths.replace_volatile(target, b"second, longer than the first")
    assert target.read_bytes() == b"second, longer than the first"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    # A new inode took the name: the old file was swapped whole, never rewritten in place.
    assert target.stat().st_ino != before
    assert _leftovers(folder, {"state.json"}) == []


def test_replace_volatile_never_flushes_the_file_or_its_folder(tmp_path, monkeypatch):
    target = paths.private_dir(tmp_path / "f") / "state.json"
    monkeypatch.setattr(paths, "flush", _no_flush)
    monkeypatch.setattr(paths, "fsync_dir", _no_flush)
    monkeypatch.setattr(paths.os, "fsync", _no_flush)
    paths.replace_volatile(target, b"data")
    paths.replace_volatile(target, b"more data")
    assert target.read_bytes() == b"more data"


@pytest.mark.parametrize("step", ["write", "replace"])
def test_a_failed_replace_volatile_keeps_the_old_file_and_leaves_no_temp_file(tmp_path, monkeypatch, step):
    folder = paths.private_dir(tmp_path / "f")
    target = folder / "state.json"
    paths.replace_volatile(target, b"old")

    def boom(*_args, **_kwargs):
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as patch:
        if step == "write":
            patch.setattr(paths, "_write_all", boom)
        else:
            patch.setattr(paths.os, "replace", boom)
        with pytest.raises(OSError, match="No space left"):
            paths.replace_volatile(target, b"new")
    assert target.read_bytes() == b"old"
    assert _leftovers(folder, {"state.json"}) == []


def test_replace_volatile_never_follows_a_link_planted_at_a_guessable_temp_name(tmp_path):
    folder = paths.private_dir(tmp_path / "f")
    victim = tmp_path / "victim"
    victim.write_bytes(b"untouched")
    target = folder / "state.json"
    name = target.name
    pid = os.getpid()
    guesses = [f"{name}.tmp", f".{name}.tmp", f"{name}.{pid}.tmp", f".{name}.{pid}.tmp", f"{name}~", f".{name}",
               f"{target.stem}.tmp", f".{target.stem}.tmp", f"{name}.new", f".{name}.new"]
    for guess in guesses:
        (folder / guess).symlink_to(victim)
    # A link at the name itself is replaced, never written through.
    target.symlink_to(victim)
    paths.replace_volatile(target, b"payload")
    assert victim.read_bytes() == b"untouched"
    assert not target.is_symlink()
    assert target.read_bytes() == b"payload"
    assert stat.S_IMODE(target.lstat().st_mode) == 0o600
    assert sorted(p.name for p in folder.iterdir() if not p.is_symlink()) == ["state.json"]
