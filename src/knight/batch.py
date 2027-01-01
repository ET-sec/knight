"""One signature over an approved plan, expanded into one approval per call.

`knight approve --plan` signs a batch: the plan's hash and the plan record
it was checked against, the run it is for, and for each chosen rank the
lane, tool, profile, target, argument hash, exec hash and test account of
that planned call, with an expiry, the operator's name and a nonce. The exec
hash, `exec_sha256`, is the one a dry run of the call sets (binding.py): it covers
the profile file, the catalog entry, the images, the isolation class, the
network mode, the limits and the capabilities, so an edit to any of them
after signing, a comment in the profile file included, refuses the call
(decision 0021). `knight approve --plan` prints the first 12 characters of
each item's argument and exec hashes beside it. The signature covers a
canonical JSON encoding of every field except the signature itself, as for a
single approval, and `signature` holds the operator's signer pair's format 2
document of kind "batch" (signer.py). Expand checks both halves against the
public pair before it reads the passkey assertion; a batch signed before the
pair, the Ed25519 half's signature in base64, is refused as one whose
signature does not match, and it lived minutes, so nothing migrates.

Before signing, the plan must reproduce from its own recorded inputs, be
recorded in this machine's audit chain, come from the scope given, and be
current: a stale plan is refused, so the operator never signs work the
facts have moved past. A plan made before the pair, whose recorded scope
signature is the Ed25519 half's alone, is refused with words to make the plan
again: `knight plan --check` reads such a plan as history, and nothing acts on
it.

At run time the harness expands the batch for one call. The call must name
the batch's plan and a rank the batch lists, and match that rank's item in
every bound field. An item with no test account matches only a call that
names none, so a batch signed before items bound the account still covers its
calls that name none, and an item binds the owner of a two-account read
(`owner_account`) the same way. An item's account or owner that is not an id of the scope's id
pattern (approval.ACCOUNT_ID) is refused before anything is signed, as
approval.sign refuses it. The expansion is an ordinary per-call approval with
the flag `signature_verified` set and a nonce of its own (the batch nonce and
the rank), so the gate checks it exactly like a single approval and the
ledger spends it once. The claim then refuses the call unless the plan
record the batch was signed against is still the newest record of its plan.

An expired batch approves nothing, and a rank the batch does not list
needs its own approval. A batch in format 1, which bound no exec hash, is
refused with "sign the plan again"; nothing migrates.

When the scope lists passkey approvers, the batch also carries a passkey
assertion under `passkey`, over the same canonical bytes, so one touch
approves the whole plan (decision 0013). Every expanded approval names that
signer.
"""

from __future__ import annotations

import copy
import json
import secrets
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from knight import anchor, approval, audit, daemons, decision, passkey, plan, signer
from knight.scope import PasskeySigner, private_pair, public_pair

FORMAT = "knight-batch-approval/2"
# An item holds a bound field only when the call does; expand holds the call to the same absence.
# `test`: an emulate call's Atomic test, which the signing line names and
# expand holds the call's own inputs to; an item of any other call holds none.
ITEM_FIELDS = ("rank", "lane", "tool", "profile", "target", "args_sha256", "exec_sha256", "account", "owner_account", "subject",
               "cloud_account", "test")
BOUND = ("lane", "tool", "profile", "target", "args_sha256", "exec_sha256", "account", "owner_account", "subject", "cloud_account")


class BatchError(Exception):
    """The batch cannot be signed, or does not approve this call."""


def canonical_bytes(batch: dict[str, Any]) -> bytes:
    body = copy.deepcopy(batch)
    body.pop("signature", None)
    body.pop("passkey", None)
    body.pop("signature_verified", None)
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _ranks(doc: dict[str, Any], wanted: list[int] | None) -> list[dict[str, Any]]:
    candidates = {c["rank"]: c for c in doc.get("candidates") or [] if isinstance(c, dict)}
    if wanted is None:
        wanted = sorted(candidates)
    if not wanted:
        raise BatchError("the plan has no candidates to approve")
    if len(set(wanted)) != len(wanted):
        raise BatchError("a rank is listed twice")
    missing = [r for r in wanted if r not in candidates]
    if missing:
        raise BatchError(f"the plan has no candidate at rank {', '.join(str(r) for r in missing)}")
    return [candidates[r] for r in sorted(wanted)]


def sign(
    doc: dict[str, Any],
    verified_scope: dict[str, Any],
    pub: Path,
    private_key_path: Path,
    run_id: str,
    ranks: list[int] | None = None,
    ttl_minutes: int = approval.TTL_DEFAULT_MINUTES,
    passkey_signer: PasskeySigner | None = None,
    before_signing: Callable[[list[int]], None] | None = None,
    on_item: Callable[[dict[str, Any], list[str]], None] | None = None,
) -> dict[str, Any]:
    """Return a signed batch approval for these ranks of a current, recorded plan.

    With passkey approvers in the scope, `passkey_signer` is asked once for the whole batch.
    `before_signing` is given the ranks once every check has passed and before anything is signed. `on_item` is given each item
    before that, with the lines a person reads of what it runs (approval.command), and the passkey page shows the same.
    """
    # Imported here: run imports this module.
    from knight import run

    operator = verified_scope.get("operator")
    if not isinstance(operator, str) or not operator:
        raise BatchError("the scope names no operator")
    if not 1 <= ttl_minutes <= approval.TTL_MAX_MINUTES:
        raise BatchError(f"ttl must be 1 to {approval.TTL_MAX_MINUTES} minutes")
    # On a host with an anchor and admin mode off, every plan batch needs a passkey (OQ7 (a)): refuse before the plan
    # is replayed when the scope lists no approver to ask.
    current = passkey.settings()
    if passkey.approvals_need_passkey(current) and not passkey.approvers(verified_scope):
        raise BatchError("the scope lists no passkey approver, and on a host with an anchor every plan batch needs a passkey signature; add one with knight approver add")
    problems = plan.check(doc, pub)
    if problems:
        raise BatchError(f"the plan does not reproduce: {problems[0]}; run knight plan --check to see why")
    engagement = doc["engagement"]
    if verified_scope.get("engagement") != engagement:
        raise BatchError(f"the scope is for {verified_scope.get('engagement')!r}, the plan for {engagement!r}")
    # Checked here on purpose: nothing is signed for a halted engagement, whether the halt is in the scope or the halt file.
    if verified_scope.get("halted") is not False or audit.halted(engagement):
        raise BatchError(f"{engagement!r} is halted; resume it before signing")
    chained = plan.against_chain(doc)
    if chained is None:
        raise BatchError(f"no audit chain for {engagement!r} here, so the plan cannot be shown to be recorded and current")
    if chained["problems"]:
        raise BatchError(f"the plan does not match the audit chain: {chained['problems'][0]}")
    text = audit.read_text(engagement)
    if text is None:
        raise BatchError("the audit chain disappeared while it was being read")
    try:
        entries = audit.verified_entries(text, engagement)
    except audit.AuditError as exc:
        raise BatchError(str(exc)) from exc
    entry, problem = decision.current_record(entries, doc["sha256"], decision.scope_sha256(verified_scope))
    if entry is None:
        raise BatchError(f"{problem}; nothing was signed")
    never: list[str] = []
    items, calls = [], {}
    lines: dict[int, list[str]] = {}
    for c in _ranks(doc, ranks):
        if "cluster_file" in c:
            raise BatchError(f"rank {c['rank']}: it reads a recorded cluster file, and a batch item names none, so nothing was signed; such a call needs no signature")
        if "artifact" in c:
            # BOUND holds no artifact, so a signature over such an item would not say which file it is for.
            raise BatchError(f"rank {c['rank']}: it reads an artifact, and a batch item names none, so nothing was signed; a call that only reads an artifact needs no signature")
        # The ranks whose call a dry run refuses are all named at once, with the ones left, after the loop.
        # A planned call names the accounts its candidate holds (plan._accounts), so the item binds them as the dry run keeps them.
        call = {"engagement": engagement, "run_id": run_id, "lane": c["lane"], "tool": c["tool"], "target": c["target"], "inputs": c["inputs"]} | plan._profile(c) | plan._accounts(c)
        try:
            dry = run.execute(call, verified_scope, pub, dry_run=True, **run.dry_of_plan(call))
        except run.RunError as exc:
            raise BatchError(f"rank {c['rank']}: {exc}") from exc
        if dry.status != "dry_run":
            never.append(f"rank {c['rank']}: {'; '.join(dry.reasons)}")
            continue
        if approval.account_refused(dry.call):
            raise BatchError(f"rank {c['rank']}: {approval.ACCOUNT_REFUSED}")
        # The plan reproduces from its recorded hashes, but what the call runs is read now: an item over a hash the
        # candidate never held could only be refused at claim, so it is never offered for a signature.
        now, recorded = dry.call.get("exec_sha256"), c.get("exec_sha256")
        if now != recorded:
            held = f"{recorded[:12]} in the plan" if isinstance(recorded, str) and recorded else "none in the plan"
            raise BatchError(f"rank {c['rank']}: what the call runs changed since the plan was made (exec_sha256 {str(now)[:12]} now, {held}); plan again")
        item = {"rank": c["rank"], **{f: dry.call[f] for f in BOUND if f in dry.call}}
        # An emulate call's test, so the line the person signs says which test runs on the host.
        test = (dry.call.get("inputs") or {}).get("test") if dry.call.get("lane") == "emulate" else None
        if isinstance(test, str):
            item["test"] = test
        items.append(item)
        calls[c["rank"]] = call
        family = run.call_family(dry.call)[0]
        try:
            approval.held_to(dry.argv, item["args_sha256"], family, run.capture_sensor(call, verified_scope))
            lines[c["rank"]] = approval.command(dry.argv, family, [*approval.member_lines(call), *run.sensor_lines(call, verified_scope), *run.confirm_lines(call, dry.argv, verified_scope)])
        except (approval.ApprovalError, daemons.DaemonError) as exc:
            raise BatchError(f"rank {c['rank']}: {exc}") from exc
        if on_item is not None:
            on_item(item, lines[c["rank"]])
    if never:
        left = ",".join(str(i["rank"]) for i in items)
        raise BatchError("; ".join([*never, "nothing was signed" + (f"; the other ranks can be signed with --ranks {left}" if left else "")]))
    if before_signing is not None:
        before_signing([i["rank"] for i in items])
    batch = {
        "format": FORMAT,
        "engagement": engagement,
        "run_id": run_id,
        "plan_sha256": doc["sha256"],
        "plan_entry": entry["seq"],
        "items": items,
        "signed_by": operator,
        "expires": (approval._now() + timedelta(minutes=ttl_minutes)).strftime(approval.STAMP),
        "nonce": secrets.token_urlsafe(16),
    }
    document = canonical_bytes(batch)
    batch["signature"] = signer.sign("batch", document, private_pair(private_key_path))
    listed = passkey.approvers(verified_scope)
    if listed and passkey_signer is not None:
        batch["passkey"] = passkey_signer(document, listed, page(batch, lines, calls))
    elif listed and passkey.approvals_need_passkey(current):
        raise BatchError("on a host with an anchor every plan batch needs a passkey signature, so this batch needs one")
    elif listed and passkey.PAIR not in passkey.approval_signers(verified_scope):
        raise BatchError("the scope lists passkey approvers and does not accept the key file alone, so this batch needs a passkey signature")
    return batch


def _unpaced(item: dict[str, Any]) -> str:
    """That a browser job among a batch's items keeps no request rate, for the person who signs (scope.unpaced_words); empty
    for any other item."""
    from knight.scope import unpaced_words

    words = unpaced_words(item)
    return f", and THIS CALL {words}" if words else ""


def _writes(item: dict[str, Any], calls: dict[int, dict[str, Any]] | None) -> str:
    """What a seeded read among a batch's items writes, and where, for the person who signs (profile.seed_words); empty for
    any other item. The item holds hashes alone, so the member and the object are read from its call."""
    from knight.profile import seed_words

    words = seed_words({**(calls or {}).get(item["rank"], {}), "tool": item["tool"], "profile": item.get("profile")})
    return "" if words is None else f", and THIS CALL {words}"


def summary(batch: dict[str, Any], calls: dict[int, dict[str, Any]] | None = None) -> str:
    """What a person sees before touching an authenticator for a batch: every job it covers, with its test account and,
    for an emulate call, the Atomic test it runs on its host, so two steps on one host read as two, and for a
    seeded read that it writes, and where, from `calls`, the calls by rank, and which of them keep no request rate."""
    jobs = "; ".join(
        f"rank {i['rank']} {i['lane']}/{i['tool']}{'/' + i['profile'] if i.get('profile') else ''} on {i['target']}"
        f"{' as account ' + str(i['account']) if 'account' in i else ''}"
        f"{', reading what account ' + str(i['owner_account']) + ' owns' if 'owner_account' in i else ''}"
        f"{', test ' + str(i['test']) if 'test' in i else ''}"
        # A cloud-audit item's subject and account: the host is the same for every subject.
        f"{', reading subject ' + str(i['subject']) if 'subject' in i else ''}"
        f"{' as cloud account ' + str(i['cloud_account']) if 'cloud_account' in i else ''}"
        f"{_writes(i, calls)}{_unpaced(i)}"
        for i in batch["items"]
    )
    return f"approve plan {batch['plan_sha256'][:12]} (record {batch['plan_entry']}) for run {batch['run_id']} of {batch['engagement']} until {batch['expires']}: {jobs}"


def page(batch: dict[str, Any], lines: dict[int, list[str]], calls: dict[int, dict[str, Any]] | None = None) -> list[str]:
    """The passkey page of a batch: its summary, with what a seeded read of `calls` writes, then a block for each rank with the
    lines of what it runs (approval.command)."""
    out = [summary(batch, calls)]
    for i in batch["items"]:
        out += ["", f"rank {i['rank']} {i['lane']}/{i['tool']}{'/' + i['profile'] if i.get('profile') else ''} on {i['target']}:", *lines[i["rank"]]]
    return out


def expand(batch: dict[str, Any], call: dict[str, Any], ref: dict[str, Any] | None, operator: Any, pub: Path, verified_scope: dict[str, Any] | None = None,
           pinned: anchor.Anchor | None | Literal["read"] = "read") -> dict[str, Any]:
    """The per-call approval this batch gives `call`, with `signature_verified` set. Raises BatchError otherwise.

    `verified_scope` brings the scope's passkey approvers; the harness always passes it. `pinned` is the anchor as
    the caller read it (passkey.settings). A call whose account is not an account id is refused first, in
    approval.ACCOUNT_NOT_COVERED.
    """
    if approval.account_refused(call):
        raise BatchError(approval.ACCOUNT_NOT_COVERED)
    if ref is None:
        raise BatchError("a batch approval covers only calls from its plan; run the calls file knight plan --calls-out wrote")
    if batch.get("format") != FORMAT:
        # Format 1 bound no exec hash, so it is refused rather than read.
        raise BatchError(f"not a {FORMAT} document; sign the plan again with knight approve --plan")
    if not batch.get("signature"):
        raise BatchError("batch has no signature")
    document = canonical_bytes(batch)
    pair = public_pair(pub)
    # Both halves of the pair, before the passkey assertion is read at all.
    try:
        signer.verify("batch", document, batch["signature"], pair)
    except signer.SignerError as exc:
        raise BatchError(f"batch signature does not match its contents: {exc}") from exc
    try:
        signed_by = passkey.check_document(batch, document, verified_scope, gated=True, pinned=pinned)
    except passkey.PasskeyError as exc:
        raise BatchError(f"batch passkey: {exc}") from exc
    if not isinstance(batch.get("nonce"), str) or not batch["nonce"]:
        raise BatchError("batch has no nonce")
    if batch.get("signed_by") != operator:
        raise BatchError(f"batch is signed by {batch.get('signed_by')!r}, the scope operator is {operator!r}")
    try:
        expires = datetime.strptime(str(batch.get("expires")), approval.STAMP).replace(tzinfo=UTC)
    except ValueError as exc:
        raise BatchError("batch expiry is not a UTC timestamp") from exc
    now = approval._now()
    if now > expires:
        raise BatchError(f"batch approval expired at {batch['expires']}; sign a new one with knight approve --plan")
    if expires > now + timedelta(minutes=approval.TTL_MAX_MINUTES):
        raise BatchError(f"batch expires at {batch['expires']}, more than {approval.TTL_MAX_MINUTES} minutes away")
    if type(batch.get("plan_entry")) is not int:
        raise BatchError("batch names no plan record")
    for field, want in (("engagement", call.get("engagement")), ("run_id", call.get("run_id")), ("plan_sha256", ref["sha256"])):
        if batch.get(field) != want:
            if field == "engagement":  # the reason goes into this engagement's chain, and the other may be another client's
                raise BatchError("batch engagement does not match the call's")
            raise BatchError(f"batch {field} {batch.get(field)!r} does not match the call's {want!r}")
    items = batch.get("items")
    if not isinstance(items, list):
        raise BatchError("batch lists no items")
    matching = [i for i in items if isinstance(i, dict) and i.get("rank") == ref["rank"]]
    if len(matching) != 1:
        raise BatchError(f"batch does not approve rank {ref['rank']} of plan {ref['sha256'][:12]}; approve it with knight approve --plan --ranks {ref['rank']}{'' if call.get('tool') == 'confirm' else ', or knight approve --call'}" if not matching else f"batch lists rank {ref['rank']} more than once")
    item = matching[0]
    for field in BOUND:
        if item.get(field) != call.get(field):
            raise BatchError(approval.mismatch(f"batch rank {ref['rank']}", field, item.get(field), call.get(field)))
    # The test the signing line named is the one the call runs; the argument hash binds it too, and this says so in words.
    # Both ways for an emulate call that runs one: an item that names no test approves none, so one call
    # has one test on the line the person signed. A read of a Caldera operation runs no test, and names none.
    if call.get("lane") == "emulate" and "test" not in item and call.get("tool") != "caldera-import":
        raise BatchError(f"batch rank {ref['rank']} names no test for this emulate call, so it approves none")
    if "test" in item and item["test"] != (call.get("inputs") or {}).get("test"):
        raise BatchError(f"batch rank {ref['rank']} test {item['test']!r} does not match the call's test")
    one = {f: call[f] for f in approval.BOUND if f in call}
    one.update(
        signed_by=batch["signed_by"],
        expires=batch["expires"],
        nonce=f"{batch['nonce']}.{ref['rank']}",
        batch={"nonce": batch["nonce"], "plan_sha256": batch["plan_sha256"], "plan_entry": batch["plan_entry"]},
        signer=signed_by,
        signature_verified=True,
    )
    return one


def load(path: Path) -> dict[str, Any]:
    try:
        return approval.load_json(path, "batch approval")
    except approval.ApprovalError as exc:
        raise BatchError(str(exc)) from exc
