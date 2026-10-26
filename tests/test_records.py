"""src/knight/records.py reads a run record only when its bytes match the hash its audit chain entry holds and its shape is a record's.

mypy holds records.py to strict typing (pyproject.toml `[tool.mypy]`), and
its shape check was split so the record body it returns is known to be a
JSON object. The refusal it gives for a record of the wrong shape did not
change.
"""

import hashlib
import json

import pytest

from knight import records, run

# Each test below pins behavior this slice must keep.


@pytest.mark.parametrize("body", [[{"call": {"target": "192.0.2.10"}}], "a string", 7, None])
def test_a_record_that_is_a_json_list_is_refused_as_having_no_call(body):
    raw = json.dumps(body).encode()
    folder = run.knight_home() / "runs" / "run-1"
    folder.mkdir(parents=True)
    (folder / "record.json").write_bytes(raw)
    entry = {"record": "record.json", "run_id": "run-1", "record_sha256": hashlib.sha256(raw).hexdigest(),
             "target": "192.0.2.10"}
    with pytest.raises(records.RecordError, match=r"^record record\.json has no call with a target$"):
        records.read_record("agent-0123456789ab", entry)
