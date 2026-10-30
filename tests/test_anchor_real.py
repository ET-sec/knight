"""The real root-owned anchor, read by an unprivileged user (step 3B/3, decision B7).

CI's policy job installs /etc/knight/anchor.toml with the command `knight anchor init --print-only` prints, under the
hosted runner's passwordless sudo, and then runs this file as the runner, an ordinary user, with
KNIGHT_REAL_ANCHOR_TESTS=1 and KNIGHT_REAL_ANCHOR_PUB naming the public key it pinned. Here the anchor module keeps its
real values: the real path, root's uid and a walk to /. tests/conftest.py `_no_anchor` leaves this file alone only
with the switch set, so in every other session these tests skip and no test reads the machine's anchor.

Nothing here writes under /etc or calls sudo: whether this user could write is asked with os.access, which changes
nothing.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from knight import anchor

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_REAL_ANCHOR_TESTS") != "1",
    reason="reads the real root-owned anchor that CI's policy job installs with sudo; set KNIGHT_REAL_ANCHOR_TESTS=1 there, never on a workstation",
)


def test_the_real_anchor_is_read_by_an_unprivileged_user(tmp_path):
    assert os.geteuid() != 0, "this test proves what an ordinary user can do, so it never runs as root"
    assert anchor.anchor_path() == anchor.REAL_PATH and anchor.ROOT_UID == 0 and anchor.STOP_AT is None
    found = anchor.load()
    assert found is not None, f"no anchor at {anchor.REAL_PATH}; the CI step installs one before this test"
    assert found.operator_keys == (anchor.fingerprint_file(Path(os.environ["KNIGHT_REAL_ANCHOR_PUB"])),)
    assert found.admin is True  # the CI step installs it with --admin, so B10's field goes through the real install
    real = Path(os.path.realpath(anchor.REAL_PATH))
    st = real.stat()
    assert st.st_uid == 0 and st.st_mode & 0o777 == 0o644
    # This user can neither change the file nor replace it, nor rename its folder away.
    for path in (real, real.parent, real.parent.parent):
        assert not os.access(path, os.W_OK), f"{path} is writable by this user"
    # A copy this user owns, with the same text, is refused.
    copy = tmp_path / "anchor.toml"
    copy.write_bytes(real.read_bytes())
    copy.chmod(0o644)
    why = anchor.root_owned_problem(copy)
    assert why is not None and "is not owned by root" in why
