"""The exit criterion of the frames slice, one test per clause, on the fake container backend and a fake daemon.

The clauses as the slice states them: a fake tool emitting an oversize member, a
wrong hash, a truncated frame or more members than declared fails with
`output_manifest` and leaves no plaintext file under the Knight home or the system
temporary folder; an input member with a wrong hash is refused before the tool
starts; a bake with a `RUN` line is refused; the manifest family passes with a broken
stand-in. The fourth clause runs in tests/injection/test_injection.py, beside the
other families, as
`test_every_hostile_frame_stream_is_refused_or_read_within_its_manifest` and
`test_the_manifest_measurement_reports_a_reader_that_reads_past_its_manifest`,
because the suite's mutator is importable only from that folder. The clauses that
need a real container and a Docker data root run in tests/test_wrapper_live.py, in
CI's lab job, as `test_a_framed_call_leaves_no_plaintext_in_the_docker_data_root`,
`test_a_halted_framed_call_leaves_no_plaintext_anywhere` and
`test_a_violating_stream_leaves_no_plaintext_anywhere`; each skips, naming why, where
it cannot read the data root, as on Docker Desktop and against knight-re.
"""

import hashlib
import subprocess
import tempfile

import pytest

import sealed
from knight import audit, daemons, failure, images, records, run
from test_images import BASE, RE_DAEMON, _bake_box
# home and verified are fixtures.
from test_run import MARKER, SCAN, VIOLATION_IDS, VIOLATIONS, WORDS, _failure, _files, _framed_nmap, _hashed_nmap, home, verified  # noqa: F401

# The four clauses, the oversize member as both of its cases: a declared cap over the profile's, and a body over its
# declared cap.
CLAUSES = ["oversize-declared", "oversize-body", "wrong-hash", "truncated-frame", "more-members-than-declared"]
CASES = [case for case, name in zip(VIOLATIONS, VIOLATION_IDS, strict=True) if name in CLAUSES]


@pytest.mark.parametrize(("cap", "written", "reason"), CASES, ids=CLAUSES)
def test_a_tool_breaking_its_manifest_fails_with_output_manifest_and_leaves_no_plaintext(verified, home, tmp_path, monkeypatch, cap, written, reason):
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp))
    fake = _framed_nmap(monkeypatch, cap)
    fake.answers["nmap.service_scan"] = lambda r: (0, written, b"the tool's own stderr " + MARKER)
    home.mkdir(parents=True, exist_ok=True)
    before = _files(home, temp)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "failed" and _failure(result) == "output_manifest"
    assert result.reasons == [f"the tool's output broke its declared manifest: {reason}"]
    assert result.failure_class == failure.TOOL and result.evidence_sha256 is None and result.assets is None
    added = _files(home, temp) - before
    evidence = sealed.evidence_file("lab-001", "0" * 64).parent
    assert not [p for p in added if p.is_relative_to(evidence) or p.is_relative_to(temp)]
    assert not [p for p in _files(home, temp) if MARKER in p.read_bytes()]
    assert MARKER.decode() not in audit.chain_path("lab-001").read_text()


def test_an_input_member_with_a_wrong_hash_is_refused_before_the_tool_starts(verified, home, monkeypatch):
    fake = _hashed_nmap(monkeypatch)
    pin = hashlib.sha256(WORDS).hexdigest()
    (home / "inputs").mkdir(parents=True)
    (home / "inputs" / pin).write_bytes(b"other words\n")
    result = run.execute(dict(SCAN, inputs={"port_profile": "top100", "wordlist": pin}), verified[0], verified[2])
    assert result.status == "failed" and "does not hash to its pinned value" in result.reasons[0]
    assert records.chain("lab-001")[-1]["data"]["status"] == "failed"
    assert fake.runs == [] and fake.events == []


def test_a_bake_with_a_run_line_is_refused(tmp_path, monkeypatch):
    _bake_box(tmp_path, f"FROM {BASE}\nCOPY tool.sh /usr/local/bin/tool\nRUN chmod 0755 /usr/local/bin/tool\n")
    ran = []

    def docker(cmd, **kwargs):
        ran.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", docker)
    with pytest.raises(images.ImageError, match=r"^cannot bake box: line 3, 'RUN chmod 0755 /usr/local/bin/tool': RUN is refused; "):
        images.bake("box", tmp_path, daemon=daemons.Daemon("knight-re", RE_DAEMON))
    assert ran == []
