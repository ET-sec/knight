"""A closed engagement whose audit chain file was removed, its closed marker left (fail-open audit E2, runs 4 and 5).

Each test starts from that state, made for real: lab-001 halted and closed through the close fixtures of
tests/test_close.py, then its chain file unlinked while `closed/lab-001` (audit.closed_path) stays. Before the fix
keystore.ensure made a new evidence key for it, a new chain started, `audit.not_closed` let an entry through, and a
refused OSINT lookup left its `osint_query` entry in that new chain. Each test says whether it failed before its fix;
the two that confirm what already held say so. Stand-in backends and test values only.
"""

import json
import os
import time

import pytest

import knightd_fixtures as kf
from knight import audit, cli, commit, keystore, records
from knightd_fixtures import short_home  # noqa: F401 - a fixture
from test_close import ENGAGEMENT, closed, halted, home, keys, pair, short, two  # noqa: F401 - fixtures
from test_keystore import passphrase
from test_osint import box  # noqa: F401 - fixture
from test_run import SCAN, docker  # noqa: F401 - fixture


def reopened(scopes, keys):  # noqa: F811
    """Close lab-001 for real, then unlink its chain file and leave its closed marker; the keys folder's names after."""
    closed(ENGAGEMENT, keys, scopes[ENGAGEMENT])
    audit.chain_path(ENGAGEMENT).unlink()
    records.forget()
    keystore.forget()
    assert audit.closed_path(ENGAGEMENT).exists() and not audit.chain_path(ENGAGEMENT).exists()
    return folder_names()


def folder_names() -> list[str] | None:
    folder = records.keys_dir(ENGAGEMENT)
    return sorted(p.name for p in folder.iterdir()) if folder.exists() else None


def written() -> list[dict]:
    """Every line the chain file holds now, read unverified; none when there is no chain file."""
    return audit.read(ENGAGEMENT)


def sealed_files() -> list[str]:
    folder = records.engagement_dir(ENGAGEMENT)
    return sorted(str(p.relative_to(folder)) for p in folder.rglob("*") if p.is_file()) if folder.exists() else []


# Failed before its fix: ensure returned a new WriterCard, wrote root.wrapped and writer.json, and started a chain
# holding a new evidence_key entry.
def test_ensure_makes_no_key_for_a_closed_engagement_whose_chain_was_removed(two, keys):  # noqa: F811
    before = reopened(two, keys)

    with pytest.raises(keystore.KeystoreError, match=rf"engagement {ENGAGEMENT} is closed .*closed/{ENGAGEMENT}"):
        keystore.ensure(ENGAGEMENT, scope=two[ENGAGEMENT])
    assert folder_names() == before
    assert written() == []


# Failed before its fix: create made a key under either custody kind.
@pytest.mark.parametrize("custody", [keystore.FileCustody, passphrase], ids=["file", "passphrase"])
def test_create_makes_no_key_for_a_closed_engagement_whose_chain_was_removed(two, keys, custody):  # noqa: F811
    before = reopened(two, keys)

    with pytest.raises(keystore.KeystoreError, match=f"engagement {ENGAGEMENT} is closed"):
        keystore.create(ENGAGEMENT, custody(), scope=two[ENGAGEMENT])
    assert folder_names() == before
    assert written() == []


def scan_call() -> dict:
    return {"engagement": ENGAGEMENT, "run_id": "r9", **SCAN}


# Failed before its fix: audit.not_closed read only the chain, so the entry was written into a new chain.
def test_not_closed_refuses_an_entry_for_a_closed_engagement_whose_chain_was_removed(two, keys):  # noqa: F811
    reopened(two, keys)

    with pytest.raises(audit.AuditError, match=rf"engagement {ENGAGEMENT} is closed .*closed/{ENGAGEMENT}"):
        audit.append(ENGAGEMENT, "operator_note", {"text": "after close"}, check=audit.not_closed(ENGAGEMENT))
    assert written() == []
    # The check a caller chains after it is not asked once the marker refuses.
    asked = []
    with pytest.raises(audit.AuditError, match="is closed"):
        audit.append(ENGAGEMENT, "operator_note", {}, check=audit.not_closed(ENGAGEMENT, lambda e: asked.append(e)))
    assert asked == [] and written() == []


#  Failed before its fix: audit.marker_refusal asked Path.exists(), which is False
# for a link that leads nowhere and for a link loop, while keystore._marker_refusal counts anything but absence as there.
# So with such a marker the keystore refused a key and audit.not_closed let an entry through.
@pytest.mark.parametrize("shape", ["link_to_nowhere", "link_loop"])
def test_a_closed_marker_that_cannot_be_followed_refuses_an_entry_as_it_refuses_a_key(home, shape):  # noqa: F811
    marker = audit.closed_path(ENGAGEMENT)
    marker.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(marker if shape == "link_loop" else marker.parent / "nowhere", marker)
    assert marker.is_symlink() and not marker.exists()
    assert keystore._marker_refusal(ENGAGEMENT) is not None
    assert audit.marker_refusal(ENGAGEMENT) is not None
    with pytest.raises(audit.AuditError, match=rf"engagement {ENGAGEMENT} is closed .*closed/{ENGAGEMENT}"):
        audit.append(ENGAGEMENT, "operator_note", {"text": "past the marker"}, check=audit.not_closed(ENGAGEMENT))
    assert written() == []
    # No marker at all is still no refusal.
    marker.unlink()
    assert audit.marker_refusal(ENGAGEMENT) is None and keystore._marker_refusal(ENGAGEMENT) is None


# Passed before this fix, as run 4 read it: commit.check called as run.py's commit calls it, with the halt read at
# the last moment (audit.halted, which reads the marker), refuses. Called read only with `halted` left out, as
# run.py:1840 and cli.py:727 call it, it refuses nothing here (an open row in the report).
def test_commit_check_at_the_commit_refuses_a_closed_engagement_whose_chain_was_removed(two, keys):  # noqa: F811
    reopened(two, keys)

    verdict = commit.check(audit.entries(ENGAGEMENT), scan_call(), nonce=None, ref=None, verified_scope=two[ENGAGEMENT],
                           expect_entry=None, halted=audit.halted(ENGAGEMENT))
    assert verdict.reason == "engagement halted by kill switch before the call's commit"
    assert written() == []


# Passed before this fix, as run 4 read it: the marker alone halts the engagement and refuses every seal.
def test_the_marker_alone_still_halts_and_refuses_a_seal(two, keys):  # noqa: F811
    reopened(two, keys)

    assert audit.halted(ENGAGEMENT) is True
    with pytest.raises(records.RecordError, match=rf"nothing can be sealed for engagement '{ENGAGEMENT}': engagement "
                                                  rf"{ENGAGEMENT} is closed"):
        records.store_evidence(ENGAGEMENT, b"test bytes after the chain was removed")
    assert sealed_files() == []
    assert written() == []


# Passed before both fixes for the chain as this test reads it from the closed state (run 5 started from a chain the
# old ensure had made): a whole `knight run` call writes nothing and starts nothing.
def test_a_knight_run_writes_nothing_for_a_closed_engagement_whose_chain_was_removed(two, keys, docker, tmp_path):  # noqa: F811
    before = reopened(two, keys)
    call = tmp_path / "call.json"
    call.write_text(json.dumps(scan_call()))

    code = cli.main(["run", "--scope", str(tmp_path / f"{ENGAGEMENT}.yaml"), "--pub", str(keys[1]), "--call", str(call)])
    assert code != 0
    assert docker.calls == [] and docker.guards == []
    assert written() == [] and folder_names() == before and sealed_files() == []


# Failed before the not_closed fix, with the keystore fix in: the refused lookup wrote one osint_query entry into a new
# chain, since its append check read only the chain. Before the keystore fix the chain also took a new evidence_key.
def test_an_osint_lookup_writes_nothing_for_a_closed_engagement_whose_chain_was_removed(two, keys, box, tmp_path):  # noqa: F811
    before = reopened(two, keys)

    code = cli.main(["osint", "run", "--scope", str(tmp_path / f"{ENGAGEMENT}.yaml"), "--pub", str(keys[1]), "--run-id",
                     "r9", "--source", "crtsh", "--kind", "domain", "--subject", "example.com"])
    assert code != 0
    assert box.cmds == [] and box.guards == []
    assert written() == [] and folder_names() == before and sealed_files() == []


# Passed before both fixes for the chain as this test reads it: knightd refuses the submit at admission on the marker.
# Under a short home, for knightd's socket (tests/knightd_fixtures.py), and halted as `two` halts lab-001.
def test_a_knightd_submit_writes_nothing_for_a_closed_engagement_whose_chain_was_removed(pair, keys, docker, tmp_path):  # noqa: F811
    halted(ENGAGEMENT)
    before = reopened(pair, keys)

    with kf.running():
        found = kf.ask(kf.submit((tmp_path / f"{ENGAGEMENT}.yaml", keys[1]), kf.calls(1), kf.operator_token(), workers=1))
        time.sleep(1)
    assert found.get("admitted") in ([], None) and "closed" in json.dumps(found)
    assert docker.calls == [] and docker.guards == []
    assert written() == [] and folder_names() == before and sealed_files() == []
