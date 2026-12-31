"""Imported at startup by a Python the tests spawn, through the PYTHONPATH tests/childenv.py builds, so the child reads no anchor.

tests/conftest.py `_no_anchor` points `anchor.anchor_path` at a file that does not exist and ends the root check at
the test's folders, in the test's own process. A child the test spawns with `python -c` starts fresh, so without this
module it would read this machine's root-owned /etc/knight/anchor.toml and refuse the test's KNIGHT_HOME as a folder
the anchor does not pin (paths.py `home`). The seams are module constants, so the child's are set here, the same way:
an edit of Knight's own code, which is the residual the anchor does not close (src/knight/anchor.py). `ENFORCE` stays
on; no child runs a call. As conftest's `_no_admin_file` does, `passkey.admin_path` names a file in the child's home
that does not exist, so the child never reads this machine's /etc/knight/knight.toml. As its `_private_vm_state` does,
`paths.vm_state` names a folder in the child's home, never the one sandbox/vm/knight-re.sh keeps in the real home.
"""
import os
from pathlib import Path

from knight import anchor, passkey, paths

_home = Path(os.environ["KNIGHT_HOME"])
anchor.anchor_path = lambda: _home / "no-anchor" / "anchor.toml"
anchor.STOP_AT = _home.parent
passkey.admin_path = lambda: _home / "admin" / "knight.toml"
paths.vm_state = lambda: _home / "vm-state" / "knight-re"
