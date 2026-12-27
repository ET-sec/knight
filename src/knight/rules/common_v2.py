"""A ranking for rule sets whose jobs name the call's test accounts: common._rank's, with each job's accounts on its row.

common._rank builds each candidate row from the fields it names, and it is frozen under web-1 (rules/__init__.py), so
a job's `account` and `owner_account`, the two test accounts a two-account read signs in as, never reach a row there.
`_rank` here runs common._rank with the set's own job rule and score, the job rule's accounts held aside by job key,
and then puts each rule job's accounts back on the row its key names. Everything else is common's: the targets, the
score, the costs, the order, the advisor's rows (which name no account) and the refusals. A set names this function
as its `rank` (RuleSet.rank) and declares this module, so the plan's rules_sha256 covers it; a set that names no rank
ranks with common._rank as before. This module imports nothing beyond knight.rules.common.
"""

from __future__ import annotations

from typing import Any

from knight.rules import common
from knight.rules.common import JobRule, PlanError, Score

# The call fields a job may name for the accounts its call signs in as, in the call's own words (decision.ACCOUNT_FIELDS).
ACCOUNT_FIELDS = ("account", "owner_account")


def _rank(sc: dict[str, Any], done: list[dict[str, Any]], w: dict[str, Any], nodes: list[dict[str, Any]], proposals: Any = (), failed: list[dict[str, Any]] = (), hashes: dict[str, Any] | None = None, *, jobs: JobRule, score: Score) -> dict[str, Any]:
    """common._rank's ranked candidates, each rule job's account fields on the row whose key the job makes.

    Two jobs that make one key with different account fields (one with none counts) are a PlanError naming the key:
    the one row could name only one pair. Two with the same fields raise nothing here, and common._rank
    then refuses the two rows of one key as it refuses any.
    """
    held: dict[str, dict[str, Any]] = {}

    def accounted(target: str, done_: list[dict[str, Any]], nodes_: list[dict[str, Any]], failed_: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        planned, notes = jobs(target, done_, nodes_, failed_)
        for job in planned:
            # The key common._rank gives the job's row, noted for every job, so a job with no accounts counts too.
            key = f"{job['lane']}/{job['tool']}/{job['mode']}/{target}{job['suffix']}"
            accounts = {f: job[f] for f in ACCOUNT_FIELDS if f in job}
            if key in held and held[key] != accounts:
                raise PlanError(f"two jobs make the job key {key} with different test accounts, so its candidate could not name the accounts its call signs in as")
            held[key] = accounts
        return planned, notes

    ranked = common._rank(sc, done, w, nodes, proposals, failed, hashes, jobs=accounted, score=score)
    for row in ranked["candidates"]:
        if row["origin"] == "rule" and row["key"] in held:
            row.update(held[row["key"]])
    return ranked
