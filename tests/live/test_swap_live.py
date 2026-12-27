"""The two-account read on the practice API: the note is verified, the owner-checked order and the public news are
dropped.

lab.up(api=True, accounts=True) brings the lab up with apishop and runs the account seeder, which registers apishop's two
test accounts, the owner and the other one, each with a password it makes as it runs, and hands them back in memory.
The test seals each with accounts.add under its own engagement, zeroes what the lab handed back, and runs one swap call
of the sign-in tool (signin, profile swap) per object of lab/answers/access.yaml through run.execute and the real gate,
each under an approval signed for that call with the throwaway operator key livelab.signed made, binding both accounts.
knight verify then judges each candidate on its swap call's own record, with no request sent again, and each object's
finding ends as the answer key says: the note, which answers any signed-in account, verified; the order, which answers
its owner alone, dropped; the news, which answers with no session too, dropped as public.

No password of either account reaches a record, the chain or an evidence file (the account test's own search,
tests/live/test_accounts_live.py, covers every other place Knight writes; this one reads what the swap adds).

The test reads the repository's own catalog, which lists signin as current since the signin move;
until then it read a copy with signin set to current. Opt in with KNIGHT_LAB_TESTS=1, in CI's lab-2 job, with --tb=short: a long
traceback prints a fixture's locals, and these hold the lab's seeded accounts.
"""

from __future__ import annotations

import os
import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

import livelab
import sealed
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from test_accounts_live import _evidence_digests, _run_records, approved, forms, password  # noqa: F401 - fixture
from knight import accounts, audit, findings, lab, run, verifier
from knight.verify import access

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

ROOT = Path(__file__).resolve().parents[2]
KEY = yaml.safe_load((ROOT / "lab" / "answers" / "access.yaml").read_text(encoding="utf-8"))
TARGET = KEY["host"]
# The answer key's sign-in step, as the scope writes it: apishop serves http alone, so the step names http.
SIGNIN = {"kind": KEY["signin"]["kind"], "path": KEY["signin"]["path"], "username_field": KEY["signin"]["username_field"],
          "password_field": KEY["signin"]["password_field"], "session": dict(KEY["signin"]["session"]),
          "check_path": KEY["signin"]["check_path"], "port": KEY["signin"]["port"], "scheme": KEY["signin"]["scheme"]}
ACCOUNTS = [{"id": role, "target": TARGET, "role": role, "credential_ref": f"apishop-{role}", "signin": SIGNIN}
            for role in lab.API_ACCOUNT_ROLES]
# Each object the answer key holds, as the signed scope lists it for the two-account read: the run loop reads only an
# object the scope's access_control list names.
ACCESS_CONTROL = [{"target": TARGET, "scheme": KEY["scheme"], "port": KEY["port"], "path": row["path"], "account": KEY["actor"],
                   "owner_account": KEY["owner"], "marker": row["marker"]} for row in KEY["objects"]]


class World:
    """One test's engagement, its signed scope and the passwords it sealed; its repr leaves the passwords out."""

    def __init__(self, tmp: Path, eng: str, public: Path, verified_scope: dict[str, Any], secrets: dict[str, bytearray]) -> None:
        self.tmp, self.eng, self.public, self.verified, self._secrets = tmp, eng, public, verified_scope, secrets

    def __repr__(self) -> str:
        return f"World({self.eng!r})"

    def secrets(self) -> dict[str, bytearray]:
        return self._secrets


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[World]:
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    eng = livelab.engagement("swap")
    _, public, verified_scope = livelab.signed(tmp_path, eng, targets=["juice-shop.lab.test", TARGET], accounts=ACCOUNTS,
                                               knowledge={"level": "gray_box"}, access_control=ACCESS_CONTROL)
    _, made = lab.up(api=True, accounts=True)
    try:
        kept = {role: bytearray(made.secret(role)) for role in lab.API_ACCOUNT_ROLES}
        for role in lab.API_ACCOUNT_ROLES:
            accounts.add(eng, role, made.secret(role), verified_scope)
    finally:
        made.zero()
    try:
        yield World(tmp_path, eng, public, verified_scope, kept)
    finally:
        for secret in kept.values():
            secret[:] = bytes(len(secret))


def show(w: World) -> None:
    """One done account call for each test account the scope lists: until then no swap and no upgrade opens a password."""
    for entry in ACCOUNTS:
        call = {"engagement": w.eng, "run_id": f"show-{entry['id']}", "lane": "web", "tool": "signin", "profile": "account", "target": TARGET,
                "account": entry["id"], "inputs": {"scheme": KEY["scheme"], "port": KEY["port"]}}
        result = run.execute(dict(call), w.verified, w.public, approval_doc=approved(w, call))
        assert result.status == "done", (entry["id"], result.status, result.reasons)


def swap_call(w: World, row: dict[str, Any], run_id: str) -> dict[str, Any]:
    return {"engagement": w.eng, "run_id": run_id, "lane": "web", "tool": "signin", "profile": "swap", "target": TARGET,
            "account": KEY["actor"], "owner_account": KEY["owner"],
            "inputs": {"scheme": KEY["scheme"], "port": KEY["port"], "method": "GET", "object": row["path"], "marker": row["marker"]}}


def list_call(w: World, run_id: str) -> dict[str, Any]:
    """Every object of the answer key in one call (the swaplist profile)."""
    return {"engagement": w.eng, "run_id": run_id, "lane": "web", "tool": "signin", "profile": "swaplist", "target": TARGET,
            "account": KEY["actor"], "owner_account": KEY["owner"],
            "inputs": {"scheme": KEY["scheme"], "port": KEY["port"], "objects": [{"object": row["path"], "marker": row["marker"]} for row in KEY["objects"]]}}


def test_the_note_is_verified_and_the_owner_checked_order_and_the_public_news_are_dropped(world: World) -> None:
    w = world
    by_path = {}
    show(w)
    for n, row in enumerate(KEY["objects"]):
        call = swap_call(w, row, f"swap-{n}")
        result = run.execute(dict(call), w.verified, w.public, approval_doc=approved(w, call))
        assert result.status == "done", (row["path"], result.status, result.reasons)
        assert result.swaps and len(result.swaps) == 1 and result.swaps[0]["error"] is None, row["path"]
        by_path[row["path"]] = result
    # Three candidates, one per object, before knight verify.
    listed = {f["location"]["path"]: f for f in findings.collect(w.eng)}
    assert sorted(listed) == sorted(by_path) and {f["status"] for f in listed.values()} == {"candidate"}
    calls = [e for e in audit.read(w.eng) if e.get("kind") == "call"]
    report = verifier.verify(w.eng, "verify-1", w.verified, w.public, workers=1)
    # knight verify sent nothing: no call entry after the three swaps.
    assert [e for e in audit.read(w.eng) if e.get("kind") == "call"] == calls
    assert len(report.outcomes) == 3, report.outcomes
    after = {f["location"]["path"]: f for f in findings.collect(w.eng)}
    for row in KEY["objects"]:
        f = after[row["path"]]
        assert f["status"] == row["verdict"], (row["path"], f["status"], f["verification"])
        assert findings.problems(f) == []
        assert f["reproduce"]["swap"]["source_entry"] == f["sources"][0]["chain_seq"]
    # One list call over the same objects reads each as its swap did, on two sign-ins, and files no second finding.
    call = list_call(w, "list-1")
    result = run.execute(dict(call), w.verified, w.public, approval_doc=approved(w, call))
    assert result.status == "done", (result.status, result.reasons)
    assert [(r["object"], r["ended"], r["stopped"]) for r in result.swaps or []] == [(n, None, None) for n in range(1, len(KEY["objects"]) + 1)]
    said = [access.judge({**r, "error": r["ended"]}, marked=True, echoed=False) for r in result.swaps or []]
    assert [{"reproduced": "verified", "not_reproduced": "dropped"}.get(v[0]) for v in said] == [row["verdict"] for row in KEY["objects"]], said
    assert sorted(f["location"]["path"] for f in findings.collect(w.eng)) == sorted(by_path)


def test_no_password_of_either_account_reaches_a_swap_record_the_chain_or_the_evidence(world: World) -> None:
    w = world
    show(w)
    for n, row in enumerate(KEY["objects"]):
        call = swap_call(w, row, f"leak-{n}")
        assert run.execute(dict(call), w.verified, w.public, approval_doc=approved(w, call)).status == "done"
    call = list_call(w, "leak-list")
    assert run.execute(dict(call), w.verified, w.public, approval_doc=approved(w, call)).status == "done"
    texts = {"the chain": audit.chain_path(w.eng).read_bytes()}
    texts |= {f"record {p.name}": sealed.raw(p) for p in _run_records(w.eng)}
    texts |= {f"evidence {d}": sealed.evidence_bytes(w.eng, d) for d in sorted(_evidence_digests(w.eng))}
    assert len(texts) > 4
    for role, secret in w.secrets().items():
        for value in (password(secret), bytes(secret)):
            found = [where for where, text in texts.items() for form in forms(value) if form in text]
            assert found == [], (role, found)
