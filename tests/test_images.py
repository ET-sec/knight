"""Edges of images.ensure on a Docker daemon that stops answering."""

import shutil
import subprocess

import pytest

import dockerargv
from knight import daemons, images


def _box(tmp_path):
    (tmp_path / "box").mkdir()
    (tmp_path / "box" / "Dockerfile").write_text("FROM scratch\n")


def test_inspecting_an_image_on_a_hung_daemon_is_an_image_error(tmp_path, monkeypatch):
    _box(tmp_path)
    calls = []

    def hung(cmd, **kw):
        calls.append((dockerargv.sub(cmd), kw.get("timeout")))
        if kw.get("timeout") is None:
            # A hung daemon never answers, so a call with no time limit would wait forever.
            raise AssertionError(f"docker {dockerargv.sub(cmd)} has no time limit and would hang")
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", hung)
    wanted = images.tag("box", tmp_path)
    with pytest.raises(images.ImageError, match=rf"^inspecting {wanted} took longer than {daemons.INSPECT_SECONDS} seconds; ") as caught:
        images.ensure("box", tmp_path, daemon=daemons.lanes())
    assert isinstance(caught.value.__cause__, subprocess.TimeoutExpired)
    assert calls == [("image", daemons.INSPECT_SECONDS)]
