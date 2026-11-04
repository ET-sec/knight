"""A stand-in for the root-owned anchor, /etc/knight/anchor.toml (step 3B).

No test writes under /etc or calls sudo. `install` writes the anchor into the test's own folder, mode 0644 in a folder
of mode 0755, and makes this user stand in for root: `anchor.ROOT_UID` is this user's uid, as `test_passkey.py`'s
`admin` fixture does for the administrator's file. `tests/conftest.py` `_no_anchor` stops the walk above the file at
pytest's base temporary folder, which this user owns, so the folders above it are not checked.
"""

from __future__ import annotations

import os
from pathlib import Path

from knight import anchor

KEY = "sha256:" + "4" * 64
OTHER_KEY = "sha256:" + "5" * 64
APPROVER = 'credential_id = "AbCdEf0123456789-_AbCdEf0123456789-_AbCdEf01234"\nname = "laptop"\n' + f'key_sha256 = "{"9" * 64}"\nalg = -7\nsynced = true\nattestation = "none"\n'


def text(state: Path | str, *, admin: str | None = None, keys: tuple[str, ...] = (KEY,), extra: str = "") -> str:
    """A whole anchor as `knight anchor init` will write it, with one approver, one data pin and the toolchain."""
    quoted = ", ".join(f'"{k}"' for k in keys)
    head = f"version = 1\nstate = \"{state}\"\nattestation_roots = [\"{'7' * 64}\"]\n"
    if admin is not None:
        head += f"admin = {admin}\n"
    return (
        head + extra + f"\n[operator]\nkeys = [{quoted}]\n\n[[approvers]]\n{APPROVER}\n"
        f"[pins]\n\"cacert.pem\" = \"{'1' * 64}\"\n\n"
        f"[toolchain]\nopa = \"{'5' * 64}\"\nsite_files = [\"__editable__.knight-0.0.1.pth:{'6' * 64}\"]\n"
    )


def install(tmp_path: Path, monkeypatch, body: str) -> Path:
    """Write `body` as the anchor in a folder of the test's own, standing in for a root-owned /etc/knight."""
    folder = tmp_path / "etc-knight"
    folder.mkdir(mode=0o755, exist_ok=True)
    folder.chmod(0o755)
    path = folder / "anchor.toml"
    path.write_text(body, encoding="utf-8")
    path.chmod(0o644)
    monkeypatch.setattr(anchor, "ROOT_UID", os.getuid())
    monkeypatch.setattr(anchor, "anchor_path", lambda: path)
    return path


def ci_runner(tmp_path: Path, lock_sha256: str) -> Path:
    """Write the CI runner marker beside the anchor `install` wrote, holding `lock_sha256` and a newline, mode 0644,
    standing in for the root-owned /etc/knight/ci-runner the CI job writes with sudo (ci.marker_path)."""
    folder = tmp_path / "etc-knight"
    folder.mkdir(mode=0o755, exist_ok=True)
    path = folder / "ci-runner"
    path.write_bytes(f"{lock_sha256}\n".encode("ascii"))
    path.chmod(0o644)
    return path
