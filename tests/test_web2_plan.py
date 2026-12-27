"""A web-2 plan on the lab scope, its swap signed with knight approve --plan, and the run taking it.

On a gray_box lab scope that lists two test accounts on one sign-in step and one access_control object, with a scan
and a crawl recorded in the chain (so the graph has seen the web app) and the sign-in tool current, as the
catalog lists it, knight plan --rules web-2 makes a plan whose swap candidate carries both accounts and
waits for a signature, and preflight does not fail. The plan reproduces (plan.check). knight approve --plan
(batch.sign) binds the swap's account and owner_account into the batch item. knight run --calls, given the call
plan.calls writes and the batch, is allowed by the real gate: the test stops the call after the gate's first answer,
so no password is opened and no container runs. A calls file that names another owner under the same rank is refused.
"""

import copy

import pytest
from opabin import needs_opa
from test_plan import TARGET, crawled, home, keys, scan, signed  # noqa: F401 - fixtures
from test_run_signin import REAL_ASK

from knight import accounts, audit, batch, decision, plan, run, scope

STEP = {"kind": "json", "path": "/api/login", "username_field": "name", "password_field": "password",
        "session": {"kind": "bearer", "name": "token"}, "check_path": "/api/session", "port": 3000, "scheme": "http"}
OWNER = {"id": "owner", "target": TARGET, "role": "owner", "credential_ref": "lab-owner", "signin": STEP}
ACTOR = {"id": "other", "target": TARGET, "role": "other", "credential_ref": "lab-other", "signin": STEP}
NOTE = {"target": TARGET, "scheme": "http", "port": 3000, "path": "/api/notes/1", "account": "other", "owner_account": "owner",
        "marker": "knight-lab-note-of-owner"}


def lab(tmp_path, keys) -> tuple:
    """The lab scope, gray_box, with the two accounts and the object, signed; a scan and a crawl in the chain."""
    path = signed(tmp_path, keys, knowledge={"level": "gray_box"}, accounts=[copy.deepcopy(OWNER), copy.deepcopy(ACTOR)],
                  access_control=[dict(NOTE)])
    scan("top100")
    crawled()
    return path, scope.verify(path, keys[1])


def made(path, keys) -> dict:
    """knight plan --rules web-2 as the command line makes it: the plan made, sealed and recorded in the chain."""
    doc = plan.make("lab-001", path, keys[1], rules="web-2")
    written, _ = plan.write(doc)
    decision.record_plan(doc, written.name)
    return doc


def the_swap(doc: dict) -> dict:
    (swap,) = [c for c in doc["candidates"] if c["tool"] == "signin"]
    return swap


@needs_opa
def test_a_web_2_plan_lists_the_swap_with_its_accounts_waiting_for_a_signature(home, tmp_path, keys):
    path, verified = lab(tmp_path, keys)
    doc = made(path, keys)
    swap = the_swap(doc)
    assert (swap["account"], swap["owner_account"], swap["profile"]) == ("other", "owner", "swap")
    assert swap["inputs"] == {"scheme": "http", "port": 3000, "method": "GET", "object": "/api/notes/1", "marker": "knight-lab-note-of-owner"}
    (record,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == decision.PLAN and e["data"]["sha256"] == doc["sha256"]]
    assert record["needs_signature"] == [swap["rank"]]
    recorded = [c for c in record["candidates"] if c["rank"] == swap["rank"]][0]
    assert (recorded["account"], recorded["owner_account"]) == ("other", "owner")
    assert plan.check(doc, keys[1]) == []


@needs_opa
def test_knight_approve_plan_binds_the_swaps_accounts_and_the_run_takes_the_call(home, tmp_path, keys, monkeypatch):
    path, verified = lab(tmp_path, keys)
    doc = made(path, keys)
    swap = the_swap(doc)
    signed_batch = batch.sign(doc, verified, keys[1], keys[0], "r9", ranks=[swap["rank"]])
    (item,) = signed_batch["items"]
    assert (item["rank"], item["account"], item["owner_account"]) == (swap["rank"], "other", "owner")
    (call,) = [c for c in plan.calls(doc, "r9") if c["rank"] == swap["rank"]]
    assert (call["account"], call["owner_account"]) == ("other", "owner")
    # The real gate answers the call's first ask; the spy keeps that answer and stops the call there.
    answers = []

    def ask(*args, **kwargs):
        answers.append(REAL_ASK(*args, **kwargs))
        return run.gate.Decision(False, ["stopped by the test after the gate's first answer"])

    monkeypatch.setattr(run.gate, "ask", ask)
    monkeypatch.setattr(accounts, "resolve", lambda *a, **k: pytest.fail("a password was opened"))
    stopped = run.execute(dict(call), verified, keys[1], batch_doc=signed_batch)
    assert stopped.status == "refused" and len(answers) == 1, (stopped.status, stopped.reasons)
    assert answers[0].allow and answers[0].reasons == [], answers[0].reasons


@needs_opa
@pytest.mark.parametrize(("change", "reason"), [({"owner_account": "other", "account": "owner"}, run.ACCESS_UNLISTED),
                                                 ({"account": "owner"}, run.OWNER_IS_ACCOUNT)], ids=["swapped", "owner-as-actor"])
def test_a_calls_file_that_names_other_accounts_under_the_rank_is_refused(home, tmp_path, keys, monkeypatch, change, reason):
    path, verified = lab(tmp_path, keys)
    doc = made(path, keys)
    swap = the_swap(doc)
    signed_batch = batch.sign(doc, verified, keys[1], keys[0], "r9", ranks=[swap["rank"]])
    (call,) = [c for c in plan.calls(doc, "r9") if c["rank"] == swap["rank"]]
    monkeypatch.setattr(accounts, "resolve", lambda *a, **k: pytest.fail("a password was opened"))
    refused = run.execute(dict(call, **change), verified, keys[1], batch_doc=signed_batch)
    assert refused.status == "refused", (refused.status, refused.reasons)
    # Swapped, the signed access_control list names no such read, before the batch item is read; one
    # account as both, the run loop's owner check refuses it, first.
    assert refused.reasons == [reason.format(rank=swap["rank"])]


@needs_opa
def test_knight_approve_plan_prints_the_swaps_object_and_marker_under_its_item(home, tmp_path, keys, capsys):
    # The --plan path, and the lines stand under the swap's own command line, before the batch
    # is signed, and once; the lines after the signature do not say them again.
    from knight import cli, records

    path, _ = lab(tmp_path, keys)
    doc = made(path, keys)
    swap = the_swap(doc)
    plan_file = records.plans_dir("lab-001") / decision.plan_entry(audit.read("lab-001"), doc["sha256"])["data"]["file"]
    capsys.readouterr()
    out = tmp_path / "batch.json"
    assert cli.main(["approve", "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1]), "--plan", str(plan_file),
                     "--run-id", "r9", "--ranks", str(swap["rank"]), "--out", str(out)]) == 0
    lines = capsys.readouterr().out.splitlines()
    shown = next(n for n, line in enumerate(lines) if line.startswith(f"rank {swap['rank']} signin on juice-shop.lab.test as account "))
    signed_item = next(n for n, line in enumerate(lines) if line.startswith(f"  rank {swap['rank']}: web/signin/swap"))
    assert shown < signed_item and lines[signed_item - 2:signed_item] == ["  object /api/notes/1", "  marker knight-lab-note-of-owner"]
    assert [line.strip() for line in lines].count("object /api/notes/1") == 1 and lines[signed_item + 1].startswith("approved plan ")
