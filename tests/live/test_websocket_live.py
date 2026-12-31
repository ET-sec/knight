"""The WebSocket Origin check on the practice API: the open socket is inconclusive for its cookie over http, and the
checked one is dropped.

lab.up(api=True, accounts=True) brings the lab up with apishop and runs the account seeder, which registers apishop's
test accounts with passwords it makes as it runs and hands them back in memory. The test seals the answer key's one
account (lab/answers/websocket.yaml, its role) with accounts.add under its own engagement, zeroes what the lab handed
back, and runs one upgrade call of the sign-in tool (signin, profile upgrade) per socket of the key through
run.execute and the real gate, each under an approval signed for that call with the throwaway operator key
livelab.signed made. Each call signs in through apishop's cookie sign-in and sends three rounds of four handshakes.
knight verify then judges each candidate on its upgrade call's own record, with no request sent again: the open
socket, which takes any Origin, is inconclusive since the lab is http, and stays a candidate; the checked socket,
which takes the lab's own Origin alone, is not reproduced and dropped. The twelve statuses of each call follow from
the socket's Origin check in the key, as tests/test_signin.py derives them for the in-process run of the same path.

The same call with no approval is refused by the gate before the password is opened or a container starts, and no
password reaches a record, the chain or an evidence file (the account test's search, tests/live/test_accounts_live.py,
covers every other place Knight writes; this one reads what the upgrade mode adds).

The test reads the repository's own catalog, which lists signin as current;
until then it read a copy with signin set to current. Opt in with KNIGHT_LAB_TESTS=1, in CI's lab-3 job, with --tb=short: a long
traceback prints a fixture's locals, and these hold a seeded account.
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
from knight import accounts, audit, daemons, findings, lab, records, run, verifier
from knight.verify import upgrade

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

ROOT = Path(__file__).resolve().parents[2]
KEY = yaml.safe_load((ROOT / "lab" / "answers" / "websocket.yaml").read_text(encoding="utf-8"))
TARGET = KEY["host"]
ROLE = KEY["role"]
# The answer key's cookie sign-in step, as the scope writes it: a cookie session sent as itself, the one session an
# upgrade call takes (run.ACCOUNT_NOT_COOKIE), over http as apishop serves.
SIGNIN = {"kind": KEY["signin"]["kind"], "path": KEY["signin"]["path"], "username_field": KEY["signin"]["username_field"],
          "password_field": KEY["signin"]["password_field"], "session": dict(KEY["signin"]["session"]),
          "check_path": KEY["signin"]["check_path"], "port": KEY["signin"]["port"], "scheme": KEY["signin"]["scheme"]}
ACCOUNTS = [{"id": ROLE, "target": TARGET, "role": ROLE, "credential_ref": f"apishop-{ROLE}", "signin": SIGNIN}]
# Each socket's twelve handshakes, from its Origin check in the key as tests/test_signin.py derives them: the own Origin
# opens, no session is 401, and a foreign Origin opens where nothing is checked and is 403 where the own one alone is
# taken. Each is (status, upgrade_ok, accept_ok).
UP, REFUSED, NO_SESSION = (101, True, True), (403, False, None), (401, False, None)
FOREIGN = {"none": UP, "own": REFUSED}
# An inconclusive verdict moves nothing, so its finding stays a candidate beside the verdict entry.
STATUS = {"inconclusive": "candidate", "not_reproduced": "dropped"}
ENTRY = {"inconclusive": "finding_replay_inconclusive", "not_reproduced": "finding_dropped"}


def shakes(row: dict[str, Any]) -> dict[str, tuple[int, bool, bool | None]]:
    return {"own": UP, "foreign_plain": FOREIGN[row["origin_check"]], "foreign_fetch": FOREIGN[row["origin_check"]], "none": NO_SESSION}


class World:
    """One test's engagement, its signed scope, the password it sealed and the spies; its repr leaves the password out."""

    def __init__(self, tmp: Path, eng: str, public: Path, verified_scope: dict[str, Any], secret: bytearray) -> None:
        self.tmp, self.eng, self.public, self.verified, self._secret = tmp, eng, public, verified_scope, secret
        self.argv: list[list[str]] = []
        self.opened: list[str] = []

    def __repr__(self) -> str:
        return f"World({self.eng!r})"

    def secret(self) -> bytearray:
        return self._secret


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[World]:
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    eng = livelab.engagement("sock")
    _, public, verified_scope = livelab.signed(tmp_path, eng, targets=["juice-shop.lab.test", TARGET], accounts=ACCOUNTS,
                                               knowledge={"level": "gray_box"})
    _, made = lab.up(api=True, accounts=True)
    try:
        kept = bytearray(made.secret(ROLE))
        accounts.add(eng, ROLE, made.secret(ROLE), verified_scope)
    finally:
        made.zero()
    w = World(tmp_path, eng, public, verified_scope, kept)
    # The spies of the account test: every docker command Knight builds, and every account it opens.
    real_argv, real_resolve = daemons.Daemon.argv, accounts.resolve

    def argv(self: daemons.Daemon, *args: str) -> list[str]:
        w.argv.append(list(args))
        return real_argv(self, *args)

    def resolve(engagement: str, account_id: str, verified: dict[str, Any], more: int = 1, **kind: Any) -> Any:
        w.opened.append(account_id)
        return real_resolve(engagement, account_id, verified, more=more, **kind)

    monkeypatch.setattr(daemons.Daemon, "argv", argv)
    monkeypatch.setattr(accounts, "resolve", resolve)
    try:
        yield w
    finally:
        kept[:] = bytes(len(kept))


def show(w: World) -> None:
    """One done account call for each test account the scope lists: until then no swap and no upgrade opens a password."""
    for entry in ACCOUNTS:
        call = {"engagement": w.eng, "run_id": f"show-{entry['id']}", "lane": "web", "tool": "signin", "profile": "account", "target": TARGET,
                "account": entry["id"], "inputs": {"scheme": KEY["scheme"], "port": KEY["port"]}}
        result = run.execute(dict(call), w.verified, w.public, approval_doc=approved(w, call))
        assert result.status == "done", (entry["id"], result.status, result.reasons)


def upgrade_call(w: World, row: dict[str, Any], run_id: str) -> dict[str, Any]:
    return {"engagement": w.eng, "run_id": run_id, "lane": "web", "tool": "signin", "profile": "upgrade", "target": TARGET,
            "account": ROLE, "inputs": {"scheme": KEY["scheme"], "port": KEY["port"], "socket": row["path"]}}


def test_the_open_socket_is_inconclusive_over_http_and_the_checked_one_is_dropped(world: World) -> None:
    w = world
    # The tool's own Origin is scheme://host_header, and the run loop builds the host header so (run.account_slots), so
    # the checked socket takes the tool's own handshake.
    assert f"{KEY['scheme']}://{findings.host_header(records.canonical_target(TARGET), KEY['scheme'], KEY['port'])}" == KEY["origin"]
    by_path = {}
    show(w)
    for n, row in enumerate(KEY["endpoints"]):
        call = upgrade_call(w, row, f"upgrade-{n}")
        result = run.execute(dict(call), w.verified, w.public, approval_doc=approved(w, call))
        assert result.status == "done", (row["path"], result.status, result.reasons)
        assert result.upgrades and len(result.upgrades) == 1, (row["path"], result.upgrades)
        (line,) = result.upgrades
        assert (line["signin_status"], line["error"]) == (200, None), (row["path"], line)
        assert {word: line[word] for word in KEY["cookie"]} == KEY["cookie"], row["path"]
        said = [{who: (one[who]["status"], one[who]["upgrade_ok"], one[who]["accept_ok"]) for who in one} for one in line["rounds"]]
        assert said == [shakes(row)] * 3, (row["path"], said)
        by_path[row["path"]] = result
    # Two candidates, one per socket, before knight verify.
    listed = {f["location"]["path"]: f for f in findings.collect(w.eng)}
    assert sorted(listed) == sorted(by_path) and {f["status"] for f in listed.values()} == {"candidate"}
    assert {f["standards"]["type"] for f in listed.values()} == {"web.websocket_origin"}
    calls = [e for e in audit.read(w.eng) if e.get("kind") == "call"]
    report = verifier.verify(w.eng, "verify-1", w.verified, w.public, workers=1)
    # knight verify sent nothing: no call entry after the two upgrade calls.
    assert [e for e in audit.read(w.eng) if e.get("kind") == "call"] == calls
    assert len(report.upgrades) == 2 and len(report.outcomes) == 2, report.outcomes
    outcomes = {o.finding: o for o in report.outcomes}
    after = {f["location"]["path"]: f for f in findings.collect(w.eng)}
    for row in KEY["endpoints"]:
        f = after[row["path"]]
        out = outcomes[f["id"]]
        assert (out.result, out.reason) == (row["verdict"], getattr(upgrade, row["reason"].upper())), (row["path"], out)
        assert f["status"] == STATUS[row["verdict"]], (row["path"], f["status"])
        assert findings.problems(f) == []
        assert out.entry is not None and out.entry["kind"] == ENTRY[row["verdict"]], (row["path"], out.entry)
        assert out.entry["data"]["upgrade"] == {"source_entry": f["sources"][0]["chain_seq"]}
        assert out.entry["data"]["reason"] == out.reason


def test_an_upgrade_call_without_its_approval_is_refused_and_sends_nothing(world: World) -> None:
    # The gate refuses an upgrade call that carries no signed approval, before the password is opened and before any
    # container starts, so no handshake reaches apishop. apishop keeps no log Knight can read, so that is read from
    # Knight's side: the account never opened, no docker command that starts a container, and no call started.
    w = world
    call = upgrade_call(w, KEY["endpoints"][0], "upgrade-unapproved")
    approved(w, call)  # the dry run passes, so the refusal below is the missing approval alone
    sent, opened = len(w.argv), len(w.opened)
    result = run.execute(dict(call), w.verified, w.public)
    assert result.status == "refused" and result.gate_refused, (result.status, result.reasons)
    assert any('signs in as a test account' in r and "needs a signed approval" in r for r in result.reasons), result.reasons
    assert w.opened[opened:] == []
    started = [args for args in w.argv[sent:] if args and args[0] in ("run", "create", "start", "exec")]
    assert started == []
    assert [e for e in audit.read(w.eng) if e.get("kind") == audit.CALL_STARTED] == []


def test_no_password_reaches_an_upgrade_record_the_chain_or_the_evidence(world: World) -> None:
    w = world
    show(w)
    for n, row in enumerate(KEY["endpoints"]):
        call = upgrade_call(w, row, f"leak-{n}")
        assert run.execute(dict(call), w.verified, w.public, approval_doc=approved(w, call)).status == "done"
    texts = {"the chain": audit.chain_path(w.eng).read_bytes()}
    texts |= {f"record {p.name}": sealed.raw(p) for p in _run_records(w.eng)}
    texts |= {f"evidence {d}": sealed.evidence_bytes(w.eng, d) for d in sorted(_evidence_digests(w.eng))}
    assert len(texts) > 4
    secret = w.secret()
    for value in (password(secret), bytes(secret)):
        found = [where for where, text in texts.items() for form in forms(value) if form in text]
        assert found == [], found
