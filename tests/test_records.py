"""src/knight/records.py reads a run record only when its bytes match the hash its audit chain entry holds and its shape is a record's.

mypy holds records.py to strict typing (pyproject.toml `[tool.mypy]`), and
its shape check was split so the record body it returns is known to be a
JSON object. The refusal it gives for a record of the wrong shape did not
change.
"""

import ast
import hashlib
import json
from pathlib import Path

import pytest

from knight import audit, cli, graph, osint, parse, records, run

ROOT = Path(__file__).resolve().parents[1]
ENGAGEMENT = "agent-0123456789ab"
NMAP = (b'<?xml version="1.0"?><nmaprun start="1"><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>'
        b'<ports><port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/></port></ports></host></nmaprun>')


def spy(monkeypatch, name: str) -> list:
    """Record every call to records.<name>, then call the real function."""
    real, seen = getattr(records, name, None), []

    def wrapped(*args, **kwargs):
        seen.append(args)
        return real(*args, **kwargs)

    monkeypatch.setattr(records, name, wrapped, raising=False)
    return seen


# Each test below failed before its fix.


def test_records_imports_no_runner():
    tree = ast.parse((ROOT / "src" / "knight" / "records.py").read_text())
    imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module == "knight" for a in n.names}
    imported |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert "run" not in imported and "knight.run" not in imported
    assert not hasattr(records, "run")


def test_the_graph_reads_every_record_through_records_py(monkeypatch):
    names = []
    for status in ("done", "done", "failed"):
        call = {"engagement": ENGAGEMENT, "run_id": "r1", "lane": "scout", "tool": "nmap", "profile": "service-scan",
                "target": "host.example.com", "resolved_address": "192.0.2.10"}
        result = run.Result(status=status, call=call)
        if status == "done" and not names:
            result.evidence_sha256 = run.store_evidence(NMAP)
            result.assets = [{"target": "host.example.com", **a} for a in parse.parse("nmap_xml_v1", NMAP)]
        names.append(run.write_record(result, {}).name)
    read, checked = spy(monkeypatch, "read_record"), spy(monkeypatch, "evidence_digest")
    built = graph.build(ENGAGEMENT)
    assert [n["id"] for n in built["nodes"] if n["kind"] == "service"] == ["service:host.example.com@192.0.2.10:80/tcp"]
    # Both finished calls are read through records.py, and the one with assets has its evidence checked there.
    assert sorted(data["record"] for _engagement, data in read) == sorted(names[:2])
    assert [name for _body, name in checked] == [names[0]]


def test_knight_osint_list_reads_through_records_py(monkeypatch, capsys):
    raw = json.dumps({"engagement": ENGAGEMENT, "run_id": "r1", "source": "crtsh", "facts": [], "people": {}}).encode()
    folder = osint.engagement_dir(ENGAGEMENT) / "records"
    folder.mkdir(parents=True)
    (folder / "20990101T000000000000Z-crtsh.json").write_bytes(raw)
    digest = run.store_evidence(raw)
    audit.append(ENGAGEMENT, osint.FACTS, {"run_id": "r1", "source": "crtsh", "record": "20990101T000000000000Z-crtsh.json",
                                         "record_sha256": digest, "evidence_sha256": digest})
    seen = spy(monkeypatch, "vouched_osint")
    assert cli.main(["osint", "list", ENGAGEMENT]) == 0
    assert seen == [(ENGAGEMENT,)]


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
