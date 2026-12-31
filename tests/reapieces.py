"""What Knight's driver of REA prints for a package it took files out of, written to the driver's form (containers/rea/driver/driver.mjs) and not recorded
from REA: its line, one answer of REA's, and the files. tests/test_rea_unpack.py holds the driver itself to parse.rea_pieces_v1."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from knight import parse

ANSWERS = b'{"a":1}\n'


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def line(package: str, held: list[bytes], answers: bytes = ANSWERS, **changed: Any) -> dict[str, Any]:
    """The line for the package of that SHA-256 and the files `held`, its own values changed by `changed`."""
    refused = changed.get("refused") is not None
    asked = [{"question": name, "answered": int(n == 0), "refused": int(refused and name == "extract_artifact"), "over": 0, "unasked": 0} for n, name in enumerate(parse.REA_UNPACKING)]
    return {"action": "unpack", "listed": None, "refused": None, "files": len(held), "same": 0, "empty": 0, "begin": 0, "large": 0, "next": None,
            "pieces": [{"sha256": sha256(data), "size": len(data)} for data in held], "asked": asked, "artifact_sha256": package, "answer_sha256": sha256(answers),
            "answer_bytes": len(answers)} | changed


def output(package: str, held: list[bytes], answers: bytes = ANSWERS, **changed: Any) -> bytes:
    return json.dumps(line(package, held, answers, **changed), separators=(",", ":")).encode() + b"\n" + answers + b"".join(held)


def refused(package: str, why: str) -> bytes:
    """The output for a package REA took nothing out of, `why` being one of parse.REA_REFUSED."""
    return output(package, [], b'{"a":1}\n{"b":2}\n', refused=why)


def samples(package: str) -> list[bytes]:
    """Outputs that show every key of a record both ways: a list and none, a reason and none, a place to go on from and none."""
    listed = dict.fromkeys(parse.REA_ENTRIES, 0) | {"file": 5, "symlink": 1}
    return [output(package, [b"\x7fELF one", b"two\n"]), output(package, [b"three"], listed=listed, files=5, same=1, empty=1, begin=1, next=2), refused(package, "path")]
