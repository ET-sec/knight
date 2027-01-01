import json
import re
import shutil
from datetime import timedelta

import pytest
import stockexploit
from opabin import needs_opa

import pairfix
import planfile
from knight import approval, audit, batch, cli, decision, dispatch, failure, gate, records, run, scope
from knight.gate import repo_root
from test_binding import read_from
from test_decision import EXAMPLE, docker, home, keys, planned, signed  # noqa: F401 - fixtures

pytestmark = needs_opa


def sign_batch(tmp_path, keys, capsys, *extra, run_id="r9", path=None, doc=None):
    """Plan unless given a plan, sign a batch over it through the command line; return scope, plan, calls and batch file."""
    calls = None
    if doc is None:
        path, doc, calls = planned(tmp_path, keys, capsys, run_id=run_id)
        # The file knight plan sealed, which the plan's newest record in the chain names.
        plan_file = records.plans_dir(doc["engagement"]) / decision.plan_entry(audit.read(doc["engagement"]), doc["sha256"])["data"]["file"]
    else:
        # A document the test hands in, changed or not, is sealed and named in the chain as a plan file would be.
        plan_file = planfile.sealed_copy(doc, tmp_path / "plan.plan")
    out = tmp_path / "batch.json"
    out.unlink(missing_ok=True)
    code = cli.main(["approve", "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1]), "--plan", str(plan_file), "--run-id", run_id, "--out", str(out), *extra])
    return code, path, doc, calls, out


def run_calls(path, keys, calls, out, tmp_path):
    calls_file = tmp_path / "calls.json"
    calls_file.write_text(json.dumps(calls))
    return cli.main(["run", "--scope", str(path), "--pub", str(keys[1]), "--calls", str(calls_file), "--batch", str(out)])


def verified(path, keys):
    return scope.verify(path, keys[1])


def test_one_signature_covers_every_planned_call(home, tmp_path, keys, capsys, docker):
    code, path, doc, calls, out = sign_batch(tmp_path, keys, capsys)
    assert code == 0
    said = capsys.readouterr().out
    assert f"approved plan {doc['sha256'][:12]}" in said
    assert "rank 1: scout/naabu on juice-shop.lab.test" in said
    signed_batch = json.loads(out.read_text())
    assert [i["rank"] for i in signed_batch["items"]] == [c["rank"] for c in doc["candidates"]]
    assert all(len(i["args_sha256"]) == 64 for i in signed_batch["items"])
    assert run_calls(path, keys, calls, out, tmp_path) == 0
    entries = audit.read("lab-001")
    done = [e["data"] for e in entries if e["kind"] == "call"]
    assert done and all(d["status"] == "done" and d["approval_basis"] == "batch" for d in done)
    # Each spend sits in its call's commit (approval.spends reads both shapes).
    spent = [e["data"] for e in approval.spends(entries)]
    assert {e["kind"] for e in approval.spends(entries)} == {"call_started"}
    assert {s["nonce"] for s in spent} == {f"{signed_batch['nonce']}.{c['rank']}" for c in calls}
    assert all(s["batch"] == signed_batch["nonce"] for s in spent)
    capsys.readouterr()
    assert cli.main(["audit", "attempts", "lab-001"]) == 0
    assert "approved: batch" in capsys.readouterr().out


def test_a_batch_runs_each_rank_once(home, tmp_path, keys, capsys, docker):
    _, path, _, calls, out = sign_batch(tmp_path, keys, capsys)
    assert run_calls(path, keys, calls, out, tmp_path) == 0
    capsys.readouterr()
    assert run_calls(path, keys, calls, out, tmp_path) == 2
    assert "already used" in capsys.readouterr().out


def test_a_planned_run_ends_where_the_scope_is_signed_again(home, tmp_path, keys, capsys, docker):
    # Each planned call left is refused, since its plan names the scope it was made from, and the
    # refusal is a plan's bookkeeping, which counts against nobody.
    import copy

    from knight import dispatch

    _, path, _, calls, out = sign_batch(tmp_path, keys, capsys)
    first = verified(path, keys)
    later = copy.deepcopy(first)
    later["window"]["end"] = "2098-01-01T00:00:00Z"
    # Signed again once the run has begun and before its call starts.
    (ran,) = dispatch.execute_many(calls, first, keys[1], workers=1, batch_doc=json.loads(out.read_text()), recheck=lambda: later)
    assert ran.status == "refused" and "made from another scope; plan again under this one" in ran.reasons[0], ran.reasons
    assert docker == []


def test_a_batch_covers_only_the_ranks_it_lists(home, tmp_path, keys, capsys, docker):
    code, path, doc, calls, out = sign_batch(tmp_path, keys, capsys, "--ranks", "1")
    assert code == 0
    assert [i["rank"] for i in json.loads(out.read_text())["items"]] == [1]
    result = run.execute(dict(calls[0], rank=2), verified(path, keys), keys[1], batch_doc=json.loads(out.read_text()))
    assert result.status == "refused"
    assert "does not approve rank 2" in result.reasons[0] and result.reasons[0].endswith("--ranks 2, or knight approve --call")
    # A confirm of a plan is never signed by itself (run.CONFIRM_BY_BATCH), so its words name the one road there is.
    with pytest.raises(batch.BatchError, match="does not approve rank 2 .*--ranks 2$"):
        batch.expand(json.loads(out.read_text()), dict(calls[0], tool="confirm"), {"sha256": doc["sha256"], "rank": 2}, "operator-1", keys[1], verified(path, keys))


@pytest.mark.parametrize(
    "change, reason",
    [
        (lambda b: b["items"][0].update(target="other.lab.test"), "does not match its contents"),
        (lambda b: b.update(signature=""), "has no signature"),
        (lambda b: b.update(signature="!!"), "batch signature does not match its contents: the signature document is not a mapping"),
        (lambda b: b.update(format="other"), "not a knight-batch-approval/2 document"),
    ],
)
def test_a_tampered_batch_is_refused(home, tmp_path, keys, capsys, docker, change, reason):
    _, path, _, calls, out = sign_batch(tmp_path, keys, capsys)
    doc = json.loads(out.read_text())
    change(doc)
    result = run.execute(dict(calls[0]), verified(path, keys), keys[1], batch_doc=doc)
    assert result.status == "refused"
    assert reason in result.reasons[0]
    assert docker == []


def hand_batch(keys, **changes):
    """A batch as batch.sign writes one, made by hand so batch.expand can be shown a signature on its own."""
    import pairfix

    doc = {"format": batch.FORMAT, "engagement": "lab-001", "run_id": "r1", "plan_sha256": "b" * 64, "plan_entry": 1, "items": [],
           "signed_by": "operator-1", "expires": (approval._now() + timedelta(minutes=5)).strftime(approval.STAMP), "nonce": "n" * 22,
           **changes}
    doc["signature"] = pairfix.pair_signed("batch", batch.canonical_bytes(doc), keys[0])
    return doc


def test_a_batch_holds_the_pairs_format_2_document(home, tmp_path, keys, capsys):
    # Car W2: failing before, a batch held the Ed25519 half's signature in base64.
    from knight import signer

    code, *_, out = sign_batch(tmp_path, keys, capsys)
    assert code == 0
    signed_batch = json.loads(out.read_text())
    assert isinstance(signed_batch["signature"], dict) and signed_batch["signature"]["format"] == 2
    signer.verify("batch", batch.canonical_bytes(signed_batch), signed_batch["signature"], scope.public_pair(keys[1]))


@pytest.mark.parametrize("forge", ["the ML-DSA half stripped", "the ML-DSA half of another pair", "an approval's document", "before the pair"])
def test_a_batch_signature_the_pair_did_not_make_whole_is_refused(home, keys, forge):
    import base64

    import pairfix

    doc = hand_batch(keys)
    covered = batch.canonical_bytes(doc)
    if forge == "an approval's document":
        doc["signature"] = pairfix.pair_signed("approval", covered, keys[0])
    elif forge == "before the pair":
        doc["signature"] = base64.b64encode(scope.private_pair(keys[0]).ed25519.sign(covered)).decode("ascii")
    else:
        doc["signature"] = pairfix.FORGED[forge]("batch", covered, keys[0])
    with pytest.raises(batch.BatchError, match="batch signature does not match its contents"):
        batch.expand(doc, {}, {"rank": 1, "sha256": "b" * 64}, "operator-1", keys[1])


def test_a_plan_recording_the_scope_signature_from_before_the_pair_is_never_signed(home, tmp_path, keys, capsys):
    # A plan an older Knight made recorded the scope's `.sig` as the Ed25519 half's base64. knight plan
    # --check reads it as history; nothing acts on it, so batch.sign refuses it and says to make the plan again.
    path, doc, _ = planned(tmp_path, keys, capsys)
    doc["recorded"]["scope_signature"] = __import__("pairfix").before_pair_scope_sig(path, keys[0]).strip()
    code, *_ = sign_batch(tmp_path, keys, capsys, path=path, doc=doc)
    assert code != 0
    err = capsys.readouterr().err
    assert "does not reproduce" in err and "make the plan again" in err, err


def resign(doc, keys, **changes):
    doc = dict(doc, **changes)
    doc["signature"] = pairfix.pair_signed("batch", batch.canonical_bytes(doc), keys[0])
    return doc


@pytest.mark.parametrize(
    "changes, reason",
    [
        ({"run_id": "r0"}, "batch run_id 'r0' does not match"),
        ({"engagement": "other"}, "batch engagement does not match the call's"),
        ({"plan_sha256": "0" * 64}, "batch plan_sha256"),
        ({"signed_by": "someone"}, "the scope operator is"),
        ({"nonce": ""}, "batch has no nonce"),
        ({"plan_entry": "3"}, "names no plan record"),
        ({"expires": "soon"}, "not a UTC timestamp"),
        ({"items": "all"}, "lists no items"),
    ],
)
def test_a_signed_batch_for_something_else_is_refused(home, tmp_path, keys, capsys, docker, changes, reason):
    _, path, _, calls, out = sign_batch(tmp_path, keys, capsys)
    doc = resign(json.loads(out.read_text()), keys, **changes)
    result = run.execute(dict(calls[0]), verified(path, keys), keys[1], batch_doc=doc)
    assert result.status == "refused"
    assert reason in result.reasons[0]


def test_a_batch_of_another_engagement_leaves_its_id_in_no_entry_of_this_chain(home, tmp_path, keys, capsys, docker):
    _, path, _, calls, out = sign_batch(tmp_path, keys, capsys)
    doc = resign(json.loads(out.read_text()), keys, engagement="other-client-007")
    result = run.execute(dict(calls[0]), verified(path, keys), keys[1], batch_doc=doc)
    chain = audit.chain_path("lab-001").read_text(encoding="utf-8")
    assert result.status == "refused" and "batch engagement does not match the call's" in chain
    assert "other-client-007" not in chain and "other-client-007" not in " ".join(result.reasons)


def test_an_item_that_differs_from_the_call_is_refused(home, tmp_path, keys, capsys, docker):
    _, path, _, calls, out = sign_batch(tmp_path, keys, capsys)
    doc = json.loads(out.read_text())
    doc["items"][0]["args_sha256"] = "0" * 64
    doc = resign(doc, keys)
    result = run.execute(dict(calls[0]), verified(path, keys), keys[1], batch_doc=doc)
    assert result.status == "refused"
    assert "args_sha256" in result.reasons[0]


def test_a_batch_v1_is_refused_and_v2_binds_each_item(home, tmp_path, keys, capsys, docker):
    code, path, doc, calls, out = sign_batch(tmp_path, keys, capsys)
    assert code == 0
    said = capsys.readouterr().out
    signed_batch = json.loads(out.read_text())
    assert signed_batch["format"] == "knight-batch-approval/2"
    for item, c in zip(signed_batch["items"], doc["candidates"], strict=True):
        # Each item carries the hash knight run sets for its call, and the operator sees its first 12 characters.
        dry = run.execute(dict(calls[c["rank"] - 1]), verified(path, keys), keys[1], dry_run=True)
        assert item["exec_sha256"] == dry.call["exec_sha256"]
        assert f"exec {item['exec_sha256'][:12]}" in said
    # A format 1 batch, even one that verifies, is refused with what to do next.
    old = resign(signed_batch, keys, format="knight-batch-approval/1", items=[{k: v for k, v in i.items() if k != "exec_sha256"} for i in signed_batch["items"]])
    result = run.execute(dict(calls[0]), verified(path, keys), keys[1], batch_doc=old)
    assert result.status == "refused"
    assert "sign the plan again with knight approve --plan" in result.reasons[0]
    # An item whose hash differs from the call's is refused, and so is an item with none.
    for items in ([dict(signed_batch["items"][0], exec_sha256="0" * 64)], [{k: v for k, v in signed_batch["items"][0].items() if k != "exec_sha256"}]):
        result = run.execute(dict(calls[0]), verified(path, keys), keys[1], batch_doc=resign(signed_batch, keys, items=items))
        assert result.status == "refused"
        assert "exec_sha256" in result.reasons[0]
    assert docker == []


def copied_repo(tmp_path, monkeypatch):
    """A copy of what the hash reads, which every exec_sha256 and every profile the harness runs then read in place of the checkout."""
    root = tmp_path / "repo"
    for name in ("catalog", "profiles", "sandbox/guard", "sandbox/holder", "containers/naabu", "containers/nmap", "sandbox/wrapper"):
        shutil.copytree(repo_root() / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
    read_from(root, monkeypatch)
    return root


def edit_memory(root, call):
    edited = root / "profiles" / call["lane"] / f"{call['tool']}.yaml"
    text, n = re.subn(r"(?m)^memory: .*$", "memory: 2g", edited.read_text(encoding="utf-8"))
    edited.write_text(text if n else text + "memory: 2g\n", encoding="utf-8")


def plan_again(result, call, doc):
    """The claim's own refusal of a planned call whose exec_sha256 moved: "plan again", marked, and counted by no run credential."""
    assert result.status == "refused" and not result.gate_refused
    assert result.reasons[0].startswith(f"the call differs from plan {doc['sha256'][:12]} rank {call['rank']} in exec_sha256"), result.reasons
    assert "plan again" in result.reasons[0]
    last = audit.read("lab-001")[-1]
    assert last["kind"] == "call" and last["data"]["claim_refused"] is True
    assert not failure.counted(last["data"])


def test_a_batch_signed_before_a_memory_edit_is_refused(home, tmp_path, keys, capsys, docker, monkeypatch):
    # A memory edit leaves every argument alone; the planned call's moved exec_sha256 refuses it at claim, before the
    # batch item is compared, so the operator reads "plan again" and the run credential counts nothing.
    root = copied_repo(tmp_path, monkeypatch)
    code, path, doc, calls, out = sign_batch(tmp_path, keys, capsys)
    assert code == 0
    signed_batch = json.loads(out.read_text())
    edit_memory(root, calls[0])
    result = run.execute(dict(calls[0]), verified(path, keys), keys[1], batch_doc=signed_batch)
    plan_again(result, calls[0], doc)
    assert docker == []


def test_an_approved_planned_call_after_a_memory_edit_reads_plan_again(home, tmp_path, keys, capsys, docker, monkeypatch):
    # The per-call approval path gives the same claim refusal as the batch path, before approval.verify compares the hash.
    root = copied_repo(tmp_path, monkeypatch)
    path, doc, calls = planned(tmp_path, keys, capsys)
    signed_call = approval.sign(run.execute(dict(calls[0]), verified(path, keys), keys[1], dry_run=True).call, "operator-1", keys[0])
    edit_memory(root, calls[0])
    result = run.execute(dict(calls[0]), verified(path, keys), keys[1], approval_doc=signed_call)
    plan_again(result, calls[0], doc)
    # Refused before its spend: the nonce stays unspent.
    assert approval.spent_at(audit.entries("lab-001"), signed_call["nonce"]) is None
    assert docker == []


def test_a_batch_is_never_signed_over_a_hash_the_plan_did_not_record(home, tmp_path, keys, capsys, docker, monkeypatch):
    # The profile moves after planning: the plan still reproduces and matches the chain, but a dry run now hashes
    # the call to a value its candidate never held, so the batch could only be refused at claim.
    root = copied_repo(tmp_path, monkeypatch)
    path, doc, calls = planned(tmp_path, keys, capsys)
    edit_memory(root, calls[0])
    asked = []
    with pytest.raises(batch.BatchError, match=rf"rank {calls[0]['rank']}: what the call runs changed since the plan was made \(exec_sha256 [0-9a-f]{{12}} now, [0-9a-f]{{12}} in the plan\); plan again"):
        batch.sign(doc, verified(path, keys), keys[1], keys[0], "r9", before_signing=asked.append)
    assert asked == []
    capsys.readouterr()
    code, *_ = sign_batch(tmp_path, keys, capsys, path=path, doc=doc)
    assert code != 0 and "plan again" in capsys.readouterr().err


def test_a_batch_names_every_rank_that_never_runs_at_once_and_the_ranks_left(home, tmp_path, keys, capsys, monkeypatch):
    # A plan may hold an IPv6 web job, which no web profile serves. Signing stopped at the first such rank and
    # named it alone, so a person learned them one try at a time. The planned jobs are naabu's; two of the three are dry
    # run here as an IPv6 ZAP call, which the real dry run refuses.
    path, doc, calls = planned(tmp_path, keys, capsys, targets=["a.lab.test", "b.lab.test", "c.lab.test"])
    gone, kept = ([c["rank"] for c in calls if (c["target"] == "b.lab.test") is keep] for keep in (False, True))
    left = ",".join(str(r) for r in kept)
    real = run.execute
    web = {"lane": "web", "tool": "zap", "profile": "baseline", "inputs": {"scheme": "http", "port": 3000, "spider_minutes": 1, "max_depth": 3}, "address_family": 6}
    monkeypatch.setattr(run, "execute", lambda call, *a, **kw: real(call if call["target"] == "b.lab.test" else {**call, **web}, *a, **kw))
    code, *_, out = sign_batch(tmp_path, keys, capsys, path=path, doc=doc)
    said = capsys.readouterr().err
    assert code == 2 and not out.exists()
    assert len(gone) >= 2 and kept
    for rank in gone:
        assert f"rank {rank}: the web/zap/baseline profile names no family 6 arguments (family_args), so knight run never makes a family 6 call to it" in said
    assert f"nothing was signed; the other ranks can be signed with --ranks {left}" in said and not any(f"rank {r}: " in said for r in kept)
    # What it says to do works, and a batch of refused ranks alone offers none.
    code, *_, out = sign_batch(tmp_path, keys, capsys, "--ranks", left, path=path, doc=doc)
    assert code == 0 and [i["rank"] for i in json.loads(out.read_text())["items"]] == kept
    capsys.readouterr()
    code, *_, out = sign_batch(tmp_path, keys, capsys, "--ranks", ",".join(str(r) for r in gone), path=path, doc=doc)
    said = capsys.readouterr().err
    assert code == 2 and "nothing was signed" in said and "--ranks" not in said and not out.exists()


def test_a_rank_listed_twice_is_refused(home, tmp_path, keys, capsys, docker):
    _, path, _, calls, out = sign_batch(tmp_path, keys, capsys)
    doc = json.loads(out.read_text())
    doc = resign(doc, keys, items=[doc["items"][0], doc["items"][0]])
    result = run.execute(dict(calls[0]), verified(path, keys), keys[1], batch_doc=doc)
    assert "more than once" in result.reasons[0]


def test_silence_is_never_consent_an_expired_batch_approves_nothing(home, tmp_path, keys, capsys, docker, monkeypatch):
    _, path, _, calls, out = sign_batch(tmp_path, keys, capsys)
    later = approval._now() + timedelta(minutes=approval.TTL_DEFAULT_MINUTES + 1)
    monkeypatch.setattr(approval, "_now", lambda: later)
    result = run.execute(dict(calls[0]), verified(path, keys), keys[1], batch_doc=json.loads(out.read_text()))
    assert result.status == "refused"
    assert "expired" in result.reasons[0]


def test_a_batch_expiring_past_the_cap_is_refused(home, tmp_path, keys, capsys, docker):
    _, path, _, calls, out = sign_batch(tmp_path, keys, capsys)
    far = (approval._now() + timedelta(minutes=approval.TTL_MAX_MINUTES + 5)).strftime(approval.STAMP)
    doc = resign(json.loads(out.read_text()), keys, expires=far)
    result = run.execute(dict(calls[0]), verified(path, keys), keys[1], batch_doc=doc)
    assert "more than" in result.reasons[0]


def test_an_off_plan_call_gets_nothing_from_a_batch(home, tmp_path, keys, capsys, docker):
    _, path, _, calls, out = sign_batch(tmp_path, keys, capsys)
    off = {k: v for k, v in calls[0].items() if k not in ("plan_sha256", "rank")}
    # Free class recon in the same file still runs, with no approval and no spend.
    result = run.execute(dict(off, run_id="r1"), verified(path, keys), keys[1], batch_doc=json.loads(out.read_text()))
    assert result.status == "done"
    assert list(approval.spends(audit.read("lab-001"))) == []
    with pytest.raises(batch.BatchError, match="covers only calls from its plan"):
        batch.expand(json.loads(out.read_text()), off, None, "operator-1", keys[1])


def test_a_newer_record_of_the_plan_voids_the_batch(home, tmp_path, keys, capsys, docker):
    _, path, doc, calls, out = sign_batch(tmp_path, keys, capsys)
    capsys.readouterr()
    # Planning again on unchanged facts records the same plan anew.
    planned(tmp_path, keys, capsys, run_id="r8")
    result = run.execute(dict(calls[0]), verified(path, keys), keys[1], batch_doc=json.loads(out.read_text()))
    assert result.status == "refused"
    assert "sign the batch again" in result.reasons[0]


def test_a_stale_plan_is_never_signed(home, tmp_path, keys, capsys, docker):
    path, doc, calls = planned(tmp_path, keys, capsys)
    # Another run's work lands after the plan.
    other = {k: v for k, v in calls[0].items() if k not in ("plan_sha256", "rank")}
    assert run.execute(dict(other, run_id="r1"), verified(path, keys), keys[1]).status == "done"
    code, *_ = sign_batch(tmp_path, keys, capsys, path=path, doc=doc)
    assert code != 0
    assert "stale" in capsys.readouterr().err


def test_a_plan_that_does_not_reproduce_is_never_signed(home, tmp_path, keys, capsys):
    path, doc, _ = planned(tmp_path, keys, capsys)
    doc["candidates"][0]["target"] = "other.lab.test"
    code, *_ = sign_batch(tmp_path, keys, capsys, path=path, doc=doc)
    assert code != 0
    assert "does not reproduce" in capsys.readouterr().err


def test_a_plan_with_no_chain_here_is_never_signed(home, tmp_path, keys, capsys, monkeypatch):
    path, doc, _ = planned(tmp_path, keys, capsys)
    monkeypatch.setattr(batch.plan, "against_chain", lambda d: None)
    with pytest.raises(batch.BatchError, match="no audit chain"):
        batch.sign(doc, verified(path, keys), keys[1], keys[0], "r9")


def test_a_plan_the_chain_contradicts_is_never_signed(home, tmp_path, keys, capsys, monkeypatch):
    path, doc, _ = planned(tmp_path, keys, capsys)
    monkeypatch.setattr(batch.plan, "against_chain", lambda d: {"problems": ["the recorded graph differs"], "behind": 0, "newer": []})
    with pytest.raises(batch.BatchError, match="the recorded graph differs"):
        batch.sign(doc, verified(path, keys), keys[1], keys[0], "r9")


def test_a_plan_from_another_scope_is_never_signed(home, tmp_path, keys, capsys):
    path, doc, _ = planned(tmp_path, keys, capsys)
    other = signed(tmp_path, keys, flagged_decoys=["decoy.lab.test"], resolved={"decoy.lab.test": []})
    with pytest.raises(batch.BatchError, match="another scope"):
        batch.sign(doc, verified(other, keys), keys[1], keys[0], "r9")


def test_a_scope_for_another_engagement_is_refused(home, tmp_path, keys, capsys):
    path, doc, _ = planned(tmp_path, keys, capsys)
    with pytest.raises(batch.BatchError, match="the scope is for"):
        batch.sign(doc, dict(verified(path, keys), engagement="other"), keys[1], keys[0], "r9")


def test_a_scope_without_an_operator_is_refused(home, tmp_path, keys, capsys):
    path, doc, _ = planned(tmp_path, keys, capsys)
    with pytest.raises(batch.BatchError, match="names no operator"):
        batch.sign(doc, dict(verified(path, keys), operator=""), keys[1], keys[0], "r9")


@pytest.mark.parametrize("ttl", [0, approval.TTL_MAX_MINUTES + 1])
def test_batch_ttl_out_of_bounds_is_refused(home, tmp_path, keys, capsys, ttl):
    path, doc, _ = planned(tmp_path, keys, capsys)
    with pytest.raises(batch.BatchError, match="ttl must be"):
        batch.sign(doc, verified(path, keys), keys[1], keys[0], "r9", ttl_minutes=ttl)


@pytest.mark.parametrize("ranks, reason", [("1,1", "listed twice"), ("99", "no candidate at rank 99"), ("x", "whole numbers"), ("0", "start at 1")])
def test_bad_ranks_are_refused(home, tmp_path, keys, capsys, ranks, reason):
    code, *_ = sign_batch(tmp_path, keys, capsys, "--ranks", ranks)
    assert code != 0
    assert reason in capsys.readouterr().err


def test_a_plan_without_candidates_cannot_be_batched():
    with pytest.raises(batch.BatchError, match="no candidates"):
        batch._ranks({"candidates": []}, None)


def test_a_candidate_the_runner_refuses_is_never_signed(home, tmp_path, keys, capsys, monkeypatch):
    path, doc, _ = planned(tmp_path, keys, capsys)
    monkeypatch.setattr(run.profile, "read", lambda lane, tool, root=None, catalog_profile=None: (_ for _ in ()).throw(run.profile.ProfileError("no profile")))
    with pytest.raises(batch.BatchError, match="rank 1: no profile"):
        batch.sign(doc, verified(path, keys), keys[1], keys[0], "r9")


def test_a_candidate_with_bad_fields_is_never_signed(home, tmp_path, keys, capsys, monkeypatch):
    path, doc, _ = planned(tmp_path, keys, capsys)
    with pytest.raises(batch.BatchError, match="rank 1: call run_id"):
        batch.sign(doc, verified(path, keys), keys[1], keys[0], "../x")


def test_approve_needs_exactly_one_of_call_and_plan(home, tmp_path, keys, capsys):
    path = signed(tmp_path, keys)
    base = ["approve", "--scope", str(path), "--key", str(keys[0]), "--out", str(tmp_path / "a.json")]
    assert cli.main(base) != 0
    assert "--call for one call or --plan" in capsys.readouterr().err
    assert cli.main([*base, "--plan", "p.json"]) != 0
    assert "--plan needs --pub and --run-id" in capsys.readouterr().err
    call = tmp_path / "call.json"
    call.write_text("{}")
    assert cli.main([*base, "--call", str(call), "--ranks", "1"]) != 0
    assert "go with --plan" in capsys.readouterr().err


def test_an_unreadable_plan_is_refused(home, tmp_path, keys, capsys):
    path = signed(tmp_path, keys)
    bad = tmp_path / "missing.plan"
    assert cli.main(["approve", "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1]), "--plan", str(bad), "--run-id", "r9", "--out", str(tmp_path / "b.json")]) != 0
    assert "cannot read plan" in capsys.readouterr().err


def test_approve_reads_a_sealed_plan_and_refuses_without_the_key(home, tmp_path, keys, capsys):
    # Approve --plan reads the plan file through records.py, so it signs a sealed plan with the key and
    # signs nothing without it.
    path = signed(tmp_path, keys)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 0
    record = capsys.readouterr().out.split("\nrecord: ")[1].split()[0]
    out = tmp_path / "batch.json"
    argv = ["approve", "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1]), "--plan", record, "--run-id", "r9", "--out", str(out)]
    assert cli.main(argv) == 0 and out.exists()
    out.unlink()
    capsys.readouterr()
    planfile.take_key()
    assert cli.main(argv) == 2
    said = capsys.readouterr()
    assert not out.exists() and "approved plan" not in said.out
    (line,) = said.err.splitlines()
    assert line.startswith("refuse: the plan for lab-001 is sealed and its key is not available here (file): "), line


def test_an_unreadable_batch_is_refused(tmp_path):
    bad = tmp_path / "b.json"
    bad.write_text("[]")
    with pytest.raises(batch.BatchError, match="not a JSON object"):
        batch.load(bad)


def test_a_batch_that_holds_one_name_twice_is_refused(tmp_path):
    # Failing before the fix: approval.load_json parsed with json.loads, which keeps the last of two values for
    # one name, so a batch holding "plan_sha256" twice was read as the second; another reader may take the first. It
    # is read as signer.loads reads a signature, a name twice refused.
    bad = tmp_path / "b.json"
    bad.write_text('{"plan_sha256": "a", "plan_sha256": "b"}')
    with pytest.raises(batch.BatchError, match=f"cannot read batch approval {bad}: a JSON object holds one name twice"):
        batch.load(bad)


def test_run_takes_one_approval_or_a_batch_not_both(home, tmp_path, keys, capsys, docker):
    _, path, _, calls, out = sign_batch(tmp_path, keys, capsys)
    with pytest.raises(run.RunError, match="not both"):
        run.execute(dict(calls[0]), verified(path, keys), keys[1], approval_doc={}, batch_doc=json.loads(out.read_text()))
    call = tmp_path / "one.json"
    call.write_text(json.dumps(calls[0]))
    assert cli.main(["run", "--scope", str(path), "--pub", str(keys[1]), "--call", str(call), "--approval", str(out), "--batch", str(out)]) != 0
    assert "not both" in capsys.readouterr().err


def test_the_dispatcher_refuses_a_call_with_its_own_approval_under_a_batch(home, tmp_path, keys, capsys, docker):
    _, path, _, calls, out = sign_batch(tmp_path, keys, capsys)
    results = dispatch.execute_many([dict(calls[0], approval={"nonce": "x"})], verified(path, keys), keys[1], batch_doc=json.loads(out.read_text()))
    assert results[0].status == "refused"
    assert "give one" in results[0].reasons[0]


def test_one_call_runs_under_a_batch(home, tmp_path, keys, capsys, docker):
    _, path, _, calls, out = sign_batch(tmp_path, keys, capsys)
    call = tmp_path / "one.json"
    call.write_text(json.dumps(calls[0]))
    assert cli.main(["run", "--scope", str(path), "--pub", str(keys[1]), "--call", str(call), "--batch", str(out)]) == 0


# --- what the gate is told ------------------------------------------------------


def test_only_the_harness_marks_a_call_planned(home, tmp_path, keys, capsys, docker, monkeypatch):
    path, _, calls = planned(tmp_path, keys, capsys)
    seen = []
    real = gate.ask
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: seen.append(dict(call)) or real(call, s, **k))
    off = {k: v for k, v in calls[0].items() if k not in ("plan_sha256", "rank")}
    run.execute(dict(off, planned=True), verified(path, keys), keys[1])
    assert seen and all("planned" not in c for c in seen)
    seen.clear()
    run.execute(dict(calls[0]), verified(path, keys), keys[1])
    assert seen and all(c.get("planned") is True for c in seen)


EXPLOIT = {"engagement": "lab-001", "run_id": "r1", **stockexploit.CALL, "target": "juice-shop.lab.test", "args_sha256": "a" * 64}


def lab_scope(path, keys, **changes):
    return dict(audit.apply_halt(verified(path, keys)), **changes)


def test_the_gate_reports_autonomous_work(home, tmp_path, keys, monkeypatch):
    stockexploit.in_catalog(monkeypatch, tmp_path)
    s = lab_scope(signed(tmp_path, keys), keys, autonomy={"level": "autonomous"})
    allowed = gate.ask(dict(EXPLOIT, planned=True), s)
    assert allowed.allow and allowed.approval_basis == "autonomous"
    off = gate.ask(EXPLOIT, s)
    assert not off.allow
    assert any("never-auto effects" in r and "off_plan" in r for r in off.reasons)


def test_the_gate_reports_standing_work_and_free_work(home, tmp_path, keys, monkeypatch):
    stockexploit.in_catalog(monkeypatch, tmp_path)
    entry = {**stockexploit.CALL, "target": "juice-shop.lab.test", "exec_sha256": "e" * 64, "expires": "2027-12-31T23:59:59Z"}
    s = lab_scope(signed(tmp_path, keys), keys, autonomy={"level": "standing"}, standing_approvals=[entry])
    assert gate.ask(dict(EXPLOIT, planned=True, exec_sha256="e" * 64), s).approval_basis == "standing"
    recon = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test"}
    assert gate.ask(recon, s).approval_basis == "none"


def test_an_unknown_basis_from_the_gate_reads_as_none(monkeypatch, tmp_path):
    monkeypatch.setattr(gate.subprocess, "run", lambda *a, **k: __import__("subprocess").CompletedProcess(a, 0, json.dumps({"result": [{"expressions": [{"value": {"allow": True, "approval_basis": "magic"}}]}]}), ""))
    assert gate.ask({}, {}).approval_basis == "none"


def test_an_unrecorded_plan_has_no_current_record():
    from knight import decision

    assert decision.current_record([], "a" * 64, "b" * 64) == (None, f"plan {'a' * 12} is not recorded in this audit chain")


def test_a_chain_that_vanishes_or_breaks_while_signing_is_refused(home, tmp_path, keys, capsys, monkeypatch):
    path, doc, _ = planned(tmp_path, keys, capsys)
    monkeypatch.setattr(batch.plan, "against_chain", lambda d: {"problems": [], "behind": 0, "newer": []})
    monkeypatch.setattr(batch.audit, "read_text", lambda engagement: None)
    with pytest.raises(batch.BatchError, match="disappeared"):
        batch.sign(doc, verified(path, keys), keys[1], keys[0], "r9")
    monkeypatch.setattr(batch.audit, "read_text", lambda engagement: "not a chain\n")
    with pytest.raises(batch.BatchError):
        batch.sign(doc, verified(path, keys), keys[1], keys[0], "r9")


def test_gate_check_ignores_a_planned_flag_in_the_call_file(home, tmp_path, keys, capsys, monkeypatch):
    stockexploit.in_catalog(monkeypatch, tmp_path)
    path = signed(tmp_path, keys, autonomy={"level": "autonomous"})
    call = tmp_path / "call.json"
    call.write_text(json.dumps(dict(EXPLOIT, planned=True)))
    assert cli.main(["gate", "check", "--scope", str(path), "--pub", str(keys[1]), "--call", str(call)]) == 2
    assert "off_plan" in capsys.readouterr().out


def test_a_planned_call_may_not_swap_its_profile(home, tmp_path, keys, capsys, docker):
    path, _, calls = planned(tmp_path, keys, capsys)
    result = run.execute(dict(calls[0], profile="live"), verified(path, keys), keys[1])
    assert result.status == "refused"
    assert "profile" in result.reasons[0]


def test_the_attempt_log_records_the_profile(home, tmp_path, keys, capsys, docker):
    path, _, calls = planned(tmp_path, keys, capsys)
    assert run.execute(dict(calls[0]), verified(path, keys), keys[1]).status == "done"
    assert [e["data"]["profile"] for e in audit.read("lab-001") if e["kind"] == "call"] == [None]


def test_preflight_asks_the_gate_about_candidates_as_planned(home, tmp_path, keys, capsys, monkeypatch):
    seen = []
    real = gate.ask
    monkeypatch.setattr(plan_module().gate, "ask", lambda call, s, **k: seen.append((call, k)) or real(call, s, **k))
    planned(tmp_path, keys, capsys)
    assert seen and all(c.get("planned") is True for c, _ in seen)
    # By the catalog the run will read, so the plan and the run are judged alike.
    assert all(k == {"catalog": plan_module().binding.read_catalog()} for _, k in seen)


def plan_module():
    from knight import plan

    return plan



# --- found by mutation testing -------------------------------------------------


@pytest.mark.parametrize("field, value", [("lane", "other"), ("tool", "nuclei"), ("profile", "other"), ("target", "other.lab.test")])
def test_every_bound_item_field_is_checked(home, tmp_path, keys, capsys, docker, field, value):
    _, path, _, calls, out = sign_batch(tmp_path, keys, capsys)
    doc = json.loads(out.read_text())
    rank = calls[0]["rank"]
    next(i for i in doc["items"] if i["rank"] == rank)[field] = value
    result = run.execute(dict(calls[0]), verified(path, keys), keys[1], batch_doc=resign(doc, keys))
    assert result.status == "refused"
    assert f"batch rank {rank} {field}" in result.reasons[0]
    assert docker == []


def test_a_batch_one_second_past_expiry_is_refused(home, tmp_path, keys, capsys, docker, monkeypatch):
    from datetime import UTC, datetime

    _, path, _, calls, out = sign_batch(tmp_path, keys, capsys)
    doc = json.loads(out.read_text())
    expires = datetime.strptime(doc["expires"], approval.STAMP).replace(tzinfo=UTC)
    monkeypatch.setattr(approval, "_now", lambda: expires + timedelta(seconds=1))
    result = run.execute(dict(calls[0]), verified(path, keys), keys[1], batch_doc=doc)
    assert result.status == "refused" and "expired" in result.reasons[0]


def test_the_expansion_keeps_the_batch_expiry_and_ignores_a_written_flag(home, tmp_path, keys, capsys, docker):
    from knight import decision

    _, path, _, calls, out = sign_batch(tmp_path, keys, capsys)
    doc = dict(json.loads(out.read_text()), signature_verified=True)
    call = run.execute(dict(calls[0]), verified(path, keys), keys[1], dry_run=True).call
    one = batch.expand(doc, call, decision.plan_ref(dict(calls[0])), verified(path, keys)["operator"], keys[1])
    assert one["expires"] == doc["expires"]
    assert one["nonce"] == f"{doc['nonce']}.{calls[0]['rank']}"


def test_call_and_plan_together_are_refused(home, tmp_path, keys, capsys):
    path = signed(tmp_path, keys)
    call = tmp_path / "call.json"
    call.write_text("{}")
    assert cli.main(["approve", "--scope", str(path), "--key", str(keys[0]), "--out", str(tmp_path / "a.json"), "--call", str(call), "--plan", "p.json", "--pub", str(keys[1]), "--run-id", "r9"]) != 0
    assert "--call for one call or --plan" in capsys.readouterr().err


def test_plan_without_a_run_id_is_refused(home, tmp_path, keys, capsys):
    path = signed(tmp_path, keys)
    assert cli.main(["approve", "--scope", str(path), "--key", str(keys[0]), "--out", str(tmp_path / "a.json"), "--plan", "p.json", "--pub", str(keys[1])]) != 0
    assert "--plan needs --pub and --run-id" in capsys.readouterr().err


def test_nothing_is_signed_for_a_halted_engagement(home, tmp_path, keys, capsys):
    path, doc, _ = planned(tmp_path, keys, capsys)
    halt = audit.halt_path("lab-001")
    halt.parent.mkdir(parents=True, exist_ok=True)
    halt.write_text(json.dumps({"engagement": "lab-001", "halted": True}))
    code, *_, out = sign_batch(tmp_path, keys, capsys, path=path, doc=doc)
    assert code != 0 and not out.exists()
    assert "is halted; resume it before signing" in capsys.readouterr().err
    halt.unlink()
    with pytest.raises(batch.BatchError, match="is halted"):
        batch.sign(doc, dict(verified(path, keys), halted=True), keys[1], keys[0], "r9")


# --- a second round of fixes ---------------------------------------------------------


def test_a_rule_that_names_a_profile_carries_it_into_calls_preflight_and_the_record(home, tmp_path, keys, monkeypatch):
    from knight import decision, plan

    doc = {"engagement": "lab-001", "sha256": "a" * 64, "candidates": [{"rank": 1, "lane": "web", "tool": "zap", "profile": "baseline", "target": "juice-shop.lab.test", "inputs": {}, "key": "web/zap"}]}
    assert plan.calls(doc, "r9")[0]["profile"] == "baseline"
    seen = []
    monkeypatch.setattr(plan.gate, "ask", lambda call, s, **k: seen.append(call) or gate.Decision(True, []))
    plan.preflight(doc, {})
    assert seen[0]["profile"] == "baseline"
    assert plan._profile({"profile": ""}) == {}
    written = []
    monkeypatch.setattr(decision.audit, "append", lambda engagement, kind, data, check=None: written.append(data))
    full = dict(doc, format="f", rules="r", advisor="off", inputs={"scope_sha256": "s"}, selected=1, skipped=[], recorded={"chain_head": None})
    full["candidates"] = [dict(doc["candidates"][0], priority="1", cost=1, origin="rule", rule="x", factors={}, exec_sha256="e" * 64)]
    decision.record_plan(full, "plan.json")
    assert written[0]["candidates"][0]["profile"] == "baseline"


ACCOUNTS = {"account": "other", "owner_account": "owner"}


def test_a_candidates_accounts_reach_calls_and_preflight_and_a_candidate_without_gets_none(home, tmp_path, keys, monkeypatch):
    # A rule that names the call's two test accounts (common_v2) puts them on its candidate, and every
    # copy of the planned call carries them as the run loop will, so the gate is asked about the call that will run.
    from knight import plan

    row = {"lane": "web", "tool": "zap", "profile": "baseline", "target": "juice-shop.lab.test", "inputs": {}, "key": "web/zap"}
    doc = {"engagement": "lab-001", "sha256": "a" * 64, "candidates": [dict(row, rank=1, **ACCOUNTS), dict(row, rank=2, key="web/zap/2")]}
    first, second = plan.calls(doc, "r9")
    assert {k: first[k] for k in ACCOUNTS} == ACCOUNTS and not set(ACCOUNTS) & set(second)
    seen = []
    monkeypatch.setattr(plan.gate, "ask", lambda call, s, **k: seen.append(call) or gate.Decision(True, []))
    plan.preflight(doc, {})
    assert {k: seen[0][k] for k in ACCOUNTS} == ACCOUNTS and not set(ACCOUNTS) & set(seen[1])
    assert plan._accounts({"account": "a"}) == {"account": "a"} and plan._accounts({"why": "x"}) == {}


@needs_opa
def test_batch_sign_dry_runs_each_planned_call_with_its_candidates_accounts(home, tmp_path, keys, capsys, monkeypatch):
    from types import SimpleNamespace

    path, doc, _ = planned(tmp_path, keys, capsys)
    real = batch._ranks
    monkeypatch.setattr(batch, "_ranks", lambda d, r: [dict(c, **ACCOUNTS) if c["rank"] == 1 else c for c in real(d, r)])
    seen = []
    monkeypatch.setattr(run, "execute", lambda call, *a, **k: seen.append(dict(call)) or SimpleNamespace(status="refused", reasons=["stop"], call=call))
    with pytest.raises(batch.BatchError, match="^rank 1: stop; nothing was signed$"):
        batch.sign(doc, verified(path, keys), keys[1], keys[0], "r9")
    assert {k: seen[0][k] for k in ACCOUNTS} == ACCOUNTS


def test_plan_dry_run_asks_about_each_planned_call_with_its_candidates_accounts(home, tmp_path, keys, capsys, monkeypatch):
    from types import SimpleNamespace

    path, doc, _ = planned(tmp_path, keys, capsys)
    doc = dict(doc, candidates=[dict(c, **ACCOUNTS) if c["rank"] == 1 else c for c in doc["candidates"]])
    seen = []
    monkeypatch.setattr(cli, "_dry_result", lambda call, *a, **k: seen.append(dict(call)) or SimpleNamespace(status="refused", reasons=["stop"]))
    cli._dry_candidates(doc, verified(path, keys), keys[1])
    assert {k: seen[0][k] for k in ACCOUNTS} == ACCOUNTS and all(not set(ACCOUNTS) & set(c) for c in seen[1:])


def test_an_empty_profile_means_no_profile_everywhere(home, tmp_path, keys, capsys, docker):
    _, path, _, calls, out = sign_batch(tmp_path, keys, capsys)
    result = run.execute(dict(calls[0], profile=""), verified(path, keys), keys[1], batch_doc=json.loads(out.read_text()))
    assert result.status == "done"


def test_a_profile_that_is_not_a_name_is_refused(home, tmp_path, keys, capsys):
    path = signed(tmp_path, keys)
    with pytest.raises(run.RunError, match="must be a profile name"):
        run.execute({"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test", "profile": 0}, verified(path, keys), keys[1])


def test_a_hand_signed_approval_claiming_a_batch_is_logged_as_signed(home, tmp_path, keys, capsys, docker):
    path, _, calls = planned(tmp_path, keys, capsys)
    dry = run.execute(dict(calls[0]), verified(path, keys), keys[1], dry_run=True)
    signed_one = approval.sign(dry.call, "operator-1", keys[0])
    signed_one["batch"] = {"nonce": "FAKE"}
    result = run.execute(dict(calls[0]), verified(path, keys), keys[1], approval_doc=signed_one)
    # The extra field breaks the signature, so it never reaches the log.
    assert result.status == "refused"
    assert "does not match its contents" in result.reasons[0]


# --- second mutation round ---------------------------------------------------------


def test_the_approval_lists_a_profiled_rank_with_its_profile(home, tmp_path, keys, capsys, monkeypatch):
    item = {"rank": 1, "lane": "infra", "tool": "metasploit", "profile": "check", "target": "juice-shop.lab.test", "args_sha256": "a" * 64, "exec_sha256": "e" * 64}
    monkeypatch.setattr(batch, "sign", lambda *a, **k: {"items": [item], "plan_sha256": "b" * 64, "plan_entry": 1, "expires": "2026-01-01T00:00:00Z"})
    code, *_ = sign_batch(tmp_path, keys, capsys)
    assert code == 0
    assert f"rank 1: infra/metasploit/check on juice-shop.lab.test  args {'a' * 12}  exec {'e' * 12}" in capsys.readouterr().out


def test_a_batch_the_gate_did_not_honor_is_not_logged_as_batch(home, tmp_path, keys, capsys, docker, monkeypatch):
    from datetime import UTC, datetime

    _, path, _, calls, out = sign_batch(tmp_path, keys, capsys)
    real = datetime.now(UTC).replace(microsecond=0)
    doc = resign(json.loads(out.read_text()), keys, expires=(real - timedelta(minutes=1)).strftime(approval.STAMP))
    # The harness clock says the batch is current; the gate's own clock says it lapsed, so the gate does not count it.
    monkeypatch.setattr(approval, "_now", lambda: real - timedelta(minutes=5))
    result = run.execute(dict(calls[0]), verified(path, keys), keys[1], batch_doc=doc)
    assert result.status == "done"
    assert [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"][-1]["approval_basis"] == "none"


def test_a_scope_with_no_halted_value_signs_nothing(home, tmp_path, keys, capsys):
    path, doc, _ = planned(tmp_path, keys, capsys)
    unhalted = {k: v for k, v in verified(path, keys).items() if k != "halted"}
    with pytest.raises(batch.BatchError, match="is halted; resume it before signing"):
        batch.sign(doc, unhalted, keys[1], keys[0], "r9")


def test_the_claim_refuses_a_swapped_profile_directly(home, tmp_path, keys, capsys):
    from knight import decision

    path, doc, calls = planned(tmp_path, keys, capsys)
    # The check the run loop's commit makes (commit.check), read only over the verified chain.
    reason, _ = decision.claim_check(audit.entries("lab-001"), {**calls[0], "profile": "check"}, {"sha256": doc["sha256"], "rank": calls[0]["rank"]}, verified(path, keys))
    assert reason is not None and "in profile" in reason


def test_a_batch_dry_run_names_the_batch_on_every_call_and_writes_nothing(home, tmp_path, keys, capsys, docker, monkeypatch):
    # knight run --calls --batch --dry-run had no test through the command line. The batch is read
    # before the dry run, every call says the dry run checks no approval, and nothing is spent or written.
    code, path, doc, calls, out = sign_batch(tmp_path, keys, capsys)
    assert code == 0
    calls_file = tmp_path / "calls.json"
    calls_file.write_text(json.dumps(calls))
    capsys.readouterr()
    entries, before, started = audit.read("lab-001"), sorted(tmp_path.rglob("*")), len(docker)
    monkeypatch.setattr(run, "write_record", lambda *a, **k: pytest.fail("a dry run reached run.write_record"))
    argv = ["run", "--scope", str(path), "--pub", str(keys[1]), "--calls", str(calls_file), "--dry-run"]
    assert cli.main([*argv, "--batch", str(out)]) == 0
    shown = capsys.readouterr().out
    assert shown.count("  approval: a dry run checks none, so the gate is asked about the call without one\n") == len(calls)
    assert shown.endswith(f"dry run: {len(calls)} calls, {len(calls)} allowed, 0 refused; nothing ran and nothing was written\n")
    assert audit.read("lab-001") == entries and sorted(tmp_path.rglob("*")) == before and len(docker) == started
    # A batch file that cannot be read refuses before any call is shown, as it refuses a run.
    out.write_text("not json")
    assert cli.main([*argv, "--batch", str(out)]) == 2
    shown = capsys.readouterr()
    assert shown.out == "" and shown.err.startswith("refuse: ") and "batch approval" in shown.err
    assert audit.read("lab-001") == entries and len(docker) == started


def test_a_batch_dry_run_says_it_checks_no_batch_signature(home, tmp_path, keys, capsys, docker):
    # Under --batch the approval line said only that no approval is checked. A dry run checks no batch
    # either, so a run under a signed batch may still refuse a call the dry run allows; each call's block says so.
    code, path, _, calls, out = sign_batch(tmp_path, keys, capsys)
    assert code == 0
    calls_file = tmp_path / "calls.json"
    calls_file.write_text(json.dumps(calls))
    capsys.readouterr()
    assert cli.main(["run", "--scope", str(path), "--pub", str(keys[1]), "--calls", str(calls_file), "--dry-run", "--batch", str(out)]) == 0
    shown = capsys.readouterr().out
    approval = "  approval: a dry run checks none, so the gate is asked about the call without one\n"
    note = "  batch: a dry run checks no batch signature, so a run under --batch may still refuse the call\n"
    assert shown.count(approval + note) == len(calls)


# --- test accounts ----------------------------
# A plan batch item binds the call's test account as it binds the target, so the approval batch.expand builds for a
# call names the account the signer saw. The batch is signed here by hand with the test's own throwaway key, over an
# item in the shape batch.sign writes; only the account differs between the item and the call.

ACCOUNT_CALL = {
    "engagement": "lab-001", "run_id": "r9", "lane": "infra", "tool": "metasploit", "profile": "check",
    "target": "juice-shop.lab.test", "args_sha256": "a" * 64, "exec_sha256": "e" * 64,
}
ACCOUNT_REF = {"sha256": "b" * 64, "rank": 1}


def account_batch(keys, **item):
    doc = {
        "format": batch.FORMAT, "engagement": ACCOUNT_CALL["engagement"], "run_id": ACCOUNT_CALL["run_id"],
        "plan_sha256": ACCOUNT_REF["sha256"], "plan_entry": 1,
        "items": [{"rank": 1, **{f: ACCOUNT_CALL[f] for f in ("lane", "tool", "profile", "target", "args_sha256", "exec_sha256")}, **item}],
        "signed_by": "operator-1", "expires": (approval._now() + timedelta(minutes=10)).strftime(approval.STAMP), "nonce": "batch-1",
    }
    return resign(doc, keys)


def expand_for(doc, keys, **call):
    return batch.expand(doc, dict(ACCOUNT_CALL, **call), dict(ACCOUNT_REF), "operator-1", keys[1], pinned=None)


def test_a_batch_item_for_account_deploy_is_not_expanded_for_the_same_call_as_admin(keys):
    with pytest.raises(batch.BatchError, match="batch rank 1 account is not the one the call names"):
        expand_for(account_batch(keys, account="deploy"), keys, account="admin")


def test_a_batch_item_with_no_account_is_not_expanded_for_the_same_call_as_deploy(keys):
    with pytest.raises(batch.BatchError, match="batch rank 1 account is not the one the call names"):
        expand_for(account_batch(keys), keys, account="deploy")


def test_a_batch_item_for_account_deploy_expands_for_that_call_with_the_account(keys):
    one = expand_for(account_batch(keys, account="deploy"), keys, account="deploy")
    assert one["signature_verified"] is True
    # The expansion is what the gate reads as input.approval, so the account reaches the gate with it.
    assert one["account"] == "deploy"


def test_a_batch_item_for_account_deploy_is_not_expanded_for_the_call_with_no_account(keys):
    with pytest.raises(batch.BatchError, match="batch rank 1 account is not the one the call names"):
        expand_for(account_batch(keys, account="deploy"), keys)


def test_a_batch_item_with_no_account_still_expands_for_a_call_with_none(keys):
    # A batch signed before the account was bound holds no account in its items; absent binds as absent.
    one = expand_for(account_batch(keys), keys)
    assert one["signature_verified"] is True and "account" not in one


def test_the_batch_fields_name_the_account():
    assert "account" in batch.BOUND and "account" in batch.ITEM_FIELDS


# Expand refuses a call whose account is outside the id pattern before it reads the batch, in one fixed
# sentence that quotes nothing of the value, however long it is or whatever it holds. A mismatch between two valid ids
# is still quoted (test_a_batch_item_for_account_deploy_is_not_expanded_for_the_same_call_as_admin).
UNBOUNDED_ACCOUNTS = {"20000 characters": "a" * 20_000, "capital": "Deploy", "newline": "x\ndeploy"}
ACCOUNT_NOT_COVERED = ("the call names an account that is not an account id of 1 to 64 characters from a-z, 0-9, _ "
                       "and -, so no approval covers it")


@pytest.mark.parametrize("value", UNBOUNDED_ACCOUNTS.values(), ids=UNBOUNDED_ACCOUNTS.keys())
@pytest.mark.parametrize("item", [{}, {"account": "deploy"}], ids=["no account", "deploy"])
def test_expand_refuses_an_account_outside_the_id_pattern_and_quotes_none_of_it(keys, value, item):
    with pytest.raises(batch.BatchError) as refused:
        expand_for(account_batch(keys, **item), keys, account=value)
    assert str(refused.value) == ACCOUNT_NOT_COVERED
    assert value not in str(refused.value) and repr(value) not in str(refused.value)


BATCH_SUMMARY = {"plan_sha256": "b" * 64, "plan_entry": 1, "run_id": "r9", "engagement": "lab-001", "expires": "2026-12-01T00:10:00Z"}
SUMMARY_ITEM = {"rank": 1, "lane": "infra", "tool": "metasploit", "profile": "check", "target": "juice-shop.lab.test"}


def test_the_batch_summary_with_no_account_is_what_it_was():
    assert batch.summary(dict(BATCH_SUMMARY, items=[SUMMARY_ITEM])) == (
        "approve plan bbbbbbbbbbbb (record 1) for run r9 of lab-001 until 2026-12-01T00:10:00Z: "
        "rank 1 infra/metasploit/check on juice-shop.lab.test"
    )


def test_the_batch_page_has_a_block_for_each_rank_and_a_line_for_each_argument():
    # Failed before: the page named the job and none of what it runs, in one paragraph.
    items = [SUMMARY_ITEM, dict(SUMMARY_ITEM, rank=2, account="deploy")]
    one = dict(BATCH_SUMMARY, items=items)
    said = batch.page(one, {1: approval.command(["check", "a b"]), 2: approval.command(["check", "c"], 6)})
    job = "infra/metasploit/check on juice-shop.lab.test:"
    assert said == [batch.summary(one), "", f"rank 1 {job}", "it runs this command line over IPv4, one argument on each line:", '  "check"', '  "a b"',
                    "", f"rank 2 {job}", "it runs this command line over IPv6, one argument on each line:", '  "check"', '  "c"']


def test_the_batch_page_says_what_a_seeded_read_writes_and_no_other_rank_does():
    # Two rules joined: the page's first line names the write, and the rank's own block follows it.
    seed = dict(SUMMARY_ITEM, lane="web", tool="signin", profile="seed")
    calls = {1: {"inputs": {"object": "/api/notes/1", "seed_field": "title"}}, 2: {"inputs": {}}}
    said = batch.page(dict(BATCH_SUMMARY, items=[seed, dict(SUMMARY_ITEM, rank=2)]), {1: ["one"], 2: ["two"]}, calls)
    assert said[0].count("THIS CALL WRITES a random canary into member title of /api/notes/1 with one PATCH") == 1
    assert said[1:] == ["", "rank 1 web/signin/seed on juice-shop.lab.test:", "one", "", "rank 2 infra/metasploit/check on juice-shop.lab.test:", "two"]


def test_approve_plan_shows_what_a_read_reads_before_the_signature_and_not_again_after(home, tmp_path, keys, capsys, monkeypatch):
    # Failed before: the object and the marker came after the batch was signed.
    path, doc, _ = planned(tmp_path, keys, capsys)
    item = {"rank": 1, "lane": "web", "tool": "signin", "profile": "swap", "target": "juice-shop.lab.test", "args_sha256": "a" * 64, "exec_sha256": "e" * 64, **ACCOUNTS}
    candidate = dict(item, inputs={"object": "/api/notes/1", "marker": "knight-lab-note-of-owner"})
    monkeypatch.setattr(cli, "_read_plan", lambda _path: dict(doc, candidates=[candidate]))

    def sign(*args, before_signing, on_item, **kwargs):
        on_item(item, ["the command line"])
        before_signing([1])
        print("SIGNED")
        return {"items": [item], "plan_sha256": "b" * 64, "plan_entry": 1, "expires": "2026-01-01T00:00:00Z"}

    monkeypatch.setattr(batch, "sign", sign)
    capsys.readouterr()
    code, *_ = sign_batch(tmp_path, keys, capsys, path=path, doc=doc)
    assert code == 0
    lines = capsys.readouterr().out.splitlines()
    at = lines.index("rank 1 signin on juice-shop.lab.test as account other, reading what account owner owns:")
    assert lines[at + 1:at + 5] == ["  the command line", "  object /api/notes/1", "  marker knight-lab-note-of-owner", "SIGNED"]
    assert sum("knight-lab-note-of-owner" in line or "/api/notes/1" in line for line in lines) == 2


def test_the_batch_summary_names_each_item_account():
    assert batch.summary(dict(BATCH_SUMMARY, items=[dict(SUMMARY_ITEM, account="deploy")])) == (
        "approve plan bbbbbbbbbbbb (record 1) for run r9 of lab-001 until 2026-12-01T00:10:00Z: "
        "rank 1 infra/metasploit/check on juice-shop.lab.test as account deploy"
    )


# A plan batch signs an item's account only when it is an id of the scope's id pattern, the one
# approval.ACCOUNT_ID holds, so the summary the signer is shown can hold nothing else. A planned call names no account
# yet, so the call each dry run here hands back is given one. A refused value is never quoted in the refusal.
BAD_ACCOUNTS = [5, None, ["deploy"], "", "Deploy", "deploy\n", "a" * 65]
ACCOUNT_REFUSED = ("the call names an account that is not an account id of 1 to 64 characters from a-z, 0-9, _ and -, "
                   "so nothing is signed")


def dry_runs_as(patch, value, owner=None):
    # The account goes on the call the dry run hands back, which batch.sign binds: a call of a profile that does not sign
    # in and names an account is refused before the gate (run.ACCOUNT_NOT_SIGNIN). An `owner`
    # goes on it as its owner_account, as a two-account read's call holds one.
    real = run.execute

    def execute(call, *args, **kwargs):
        result = real(call, *args, **kwargs)
        if kwargs.get("dry_run"):
            result.call = dict(result.call, account=value, **({"owner_account": owner} if owner is not None else {}))
        return result

    patch.setattr(run, "execute", execute)


def test_a_batch_is_never_signed_for_an_account_outside_the_id_pattern(home, tmp_path, keys, capsys):
    path, doc, _ = planned(tmp_path, keys, capsys)
    for value in BAD_ACCOUNTS:
        asked = []
        with pytest.MonkeyPatch.context() as patch, pytest.raises(batch.BatchError) as refused:
            dry_runs_as(patch, value)
            batch.sign(doc, verified(path, keys), keys[1], keys[0], "r9", before_signing=asked.append)
        assert str(refused.value) == f"rank 1: {ACCOUNT_REFUSED}"
        assert asked == []


def test_approve_plan_writes_nothing_for_an_account_outside_the_id_pattern(home, tmp_path, keys, capsys, monkeypatch):
    path, doc, _ = planned(tmp_path, keys, capsys)
    dry_runs_as(monkeypatch, "Deploy")
    code, _, _, _, out = sign_batch(tmp_path, keys, capsys, path=path, doc=doc)
    said = capsys.readouterr()
    assert code == 2 and ACCOUNT_REFUSED in said.err and "approved plan" not in said.out
    assert not out.exists()


def test_a_summary_of_a_signed_batch_never_holds_a_refused_account(home, tmp_path, keys, capsys):
    path, doc, _ = planned(tmp_path, keys, capsys)
    shown = {}
    for value in [*BAD_ACCOUNTS, "deploy", "a" * 64]:
        with pytest.MonkeyPatch.context() as patch:
            dry_runs_as(patch, value)
            try:
                shown[repr(value)] = batch.summary(batch.sign(doc, verified(path, keys), keys[1], keys[0], "r9"))
            except batch.BatchError:
                pass
    assert sorted(shown) == sorted([repr("deploy"), repr("a" * 64)])
    for value in ("deploy", "a" * 64):
        assert f" as account {value}" in shown[repr(value)]
        assert all(f" as account {value}" in job for job in shown[repr(value)].split(": ", 1)[1].split("; "))


# knight approve --plan prints the account on each item's line that has one, after the item's ports, as it
# prints them. An item with no account prints what it printed before. The signed batch is unchanged.
def item_lines(said):
    # The estimate shown before signing has lines of its own that start "  rank 1  ", with no colon.
    return [line for line in said.splitlines() if re.match(r"  rank \d+: ", line)]


def item_line(item, doc):
    ports = next(c for c in doc["candidates"] if c["rank"] == item["rank"]).get("inputs", {}).get("ports")
    named = f"  ports {','.join(str(p) for p in ports)}" if isinstance(ports, list) and ports else ""
    profile = f"/{item['profile']}" if item.get("profile") else ""
    return (f"  rank {item['rank']}: {item['lane']}/{item['tool']}{profile} on {item['target']}  args {item['args_sha256'][:12]}  "
            f"exec {item['exec_sha256'][:12]}{named}")


def test_approve_plan_names_the_account_of_each_item(home, tmp_path, keys, capsys, monkeypatch):
    path, doc, _ = planned(tmp_path, keys, capsys)
    dry_runs_as(monkeypatch, "deploy")
    code, _, _, _, out = sign_batch(tmp_path, keys, capsys, path=path, doc=doc)
    assert code == 0
    items = json.loads(out.read_text())["items"]
    assert items and all(i["account"] == "deploy" for i in items)
    assert item_lines(capsys.readouterr().out) == [item_line(i, doc) + "  account deploy" for i in items]


def test_approve_plan_with_no_account_prints_what_it_did(home, tmp_path, keys, capsys):
    code, _, doc, _, out = sign_batch(tmp_path, keys, capsys)
    assert code == 0
    signed_batch = json.loads(out.read_text())
    assert all("account" not in i for i in signed_batch["items"])
    said = capsys.readouterr().out
    assert item_lines(said) == [item_line(i, doc) for i in signed_batch["items"]]
    ranks = ", ".join(str(i["rank"]) for i in signed_batch["items"])
    assert said.endswith(f"approved plan {signed_batch['plan_sha256'][:12]} (record {signed_batch['plan_entry']}) ranks {ranks} "
                         f"for run r9 until {signed_batch['expires']}; wrote {out}\n")


# --- the owner of a two-account read ---------------------------------------------------------
# A batch item binds the call's owner_account as it binds its account. Each test below failed before: batch.BOUND and
# ITEM_FIELDS held no owner_account.


def test_the_batch_fields_name_the_owner_account():
    assert "owner_account" in batch.BOUND and "owner_account" in batch.ITEM_FIELDS
    # A cloud-audit call's subject and account follow them.
    assert batch.ITEM_FIELDS[-5:-1] == ("account", "owner_account", "subject", "cloud_account")
    assert batch.BOUND[-4:] == ("account", "owner_account", "subject", "cloud_account")


@pytest.mark.parametrize("value", UNBOUNDED_ACCOUNTS.values(), ids=UNBOUNDED_ACCOUNTS.keys())
def test_expand_refuses_an_owner_outside_the_id_pattern_and_quotes_none_of_it(keys, value):
    with pytest.raises(batch.BatchError) as refused:
        expand_for(account_batch(keys, account="deploy"), keys, account="deploy", owner_account=value)
    assert str(refused.value) == ACCOUNT_NOT_COVERED
    assert value not in str(refused.value)


def test_the_batch_summary_names_each_item_owner():
    item = dict(SUMMARY_ITEM, account="other", owner_account="owner")
    assert batch.summary(dict(BATCH_SUMMARY, items=[item])) == (
        "approve plan bbbbbbbbbbbb (record 1) for run r9 of lab-001 until 2026-12-01T00:10:00Z: "
        "rank 1 infra/metasploit/check on juice-shop.lab.test as account other, reading what account owner owns"
    )


# The list knight approve --plan prints once the batch is signed names each item's
# owner after its account, as batch.summary words it, since the owner is bound in the signature too. It failed before:
# the line named the account alone.
def test_approve_plan_names_the_owner_of_each_item_that_holds_one(home, tmp_path, keys, capsys, monkeypatch):
    path, doc, _ = planned(tmp_path, keys, capsys)
    dry_runs_as(monkeypatch, "other", owner="owner")
    code, _, _, _, out = sign_batch(tmp_path, keys, capsys, path=path, doc=doc)
    assert code == 0
    items = json.loads(out.read_text())["items"]
    assert items and all((i["account"], i["owner_account"]) == ("other", "owner") for i in items)
    assert item_lines(capsys.readouterr().out) == [item_line(i, doc) + "  account other, reading what account owner owns" for i in items]


# The list knight approve --plan prints once the batch is
# signed names an emulate item's Atomic test after its account, as batch.summary words it, since the item binds the
# test too. It failed before: the line named the account alone.
def test_approve_plan_names_the_test_of_each_emulate_item(home, tmp_path, keys, capsys, monkeypatch):
    path, doc, _ = planned(tmp_path, keys, capsys)
    atomic = "T1082/cccb070c-df86-4216-a5bc-9fb60c74e27c"
    real = run.execute

    def execute(call, *args, **kwargs):
        result = real(call, *args, **kwargs)
        if kwargs.get("dry_run"):
            result.call = dict(result.call, lane="emulate", account="atomic", inputs=dict(result.call.get("inputs") or {}, test=atomic))
        return result

    monkeypatch.setattr(run, "execute", execute)
    code, _, _, _, out = sign_batch(tmp_path, keys, capsys, path=path, doc=doc)
    assert code == 0
    items = json.loads(out.read_text())["items"]
    assert items and all((i["lane"], i["account"], i["test"]) == ("emulate", "atomic", atomic) for i in items)
    assert item_lines(capsys.readouterr().out) == [item_line(i, doc) + f"  account atomic, test {atomic}" for i in items]
