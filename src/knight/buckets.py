"""What a storage service's answers say about one bucket, read from the call's egress proxy and from no word of the program's.

S3Scanner asks two questions with no key, and the first of them twice: HEAD of the bucket, GET of its permission list
(`?acl=`), and HEAD again. HEAD says whether a bucket of the name answers there and whether a stranger may list its files, the
list whether a stranger may read who holds which right. The program prints `exists` after an error too and ends with 0 on
each, so neither is read from what it says. It asks a question again by itself after a 5xx, so the last try of each counts, and
it leaves out the second HEAD where the list gives anyone signed in to that cloud every right. Who holds which right is read from
the list the store sent (osint_parse.s3scanner_json_v1), and the program's own line is only held against it.
"""

from __future__ import annotations

import json
from typing import Any

YES, NO, NOT_KNOWN = "yes", "no", "not known"
# A redirect names another place, and a 400 is what a store can say of a bucket whose region is another one. Neither proves it.
ELSEWHERE = (301, 302, 307, 308, 400)
OPEN_OR_CLOSED = {200: YES, 403: NO}
# The word in the reply to a stranger who asks for the list of a bucket that is closed to them. A 403 with another one can come from
# something in front of the store, which would then answer so for every name.
DENIED = b"<Code>AccessDenied</Code>"
# The start of a bucket at Google, whose list comes in a form of its own that S3Scanner does not read.
GOOGLE = "gcs/"
# Google answers with a 400 where a bucket's rights stand in its policy alone, so that it has no list. That it does was read on its
# pages; these words stand in its answers to like questions and were not seen for this one. Without them nothing is known.
POLICY_ALONE = b"uniform bucket-level access"


def asked(envs: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """The HEADs before the permission list was asked for, the asks for it, and the HEADs after them."""
    first: list[dict[str, Any]] = []
    rights: list[dict[str, Any]] = []
    last: list[dict[str, Any]] = []
    for env in envs:
        if not env["question"].startswith("HEAD "):
            rights.append(env)
        else:
            (last if rights else first).append(env)
    return first, rights, last


def answered(env: dict[str, Any]) -> int | None:
    """The status of an answer that arrived whole, and None for one that broke off or never came: such a one settles nothing."""
    return None if env.get("error") else env["status"]


def judged(envs: list[dict[str, Any]], bucket: str) -> dict[str, str]:
    """`exists`, `listing` and `permissions`, each yes, no or not known, and `elsewhere` when the store sent the caller on.

    `listing` is no when a stranger cannot list the files. Whether a stranger can read a file whose name it knows was not
    looked at, and nothing here says so. Two HEADs that speak against each other settle nothing. Nor does a HEAD's 403 by itself: it
    has no word of the store's with it, and something in front of the store can answer so for every name. It counts beside an
    answer to the question for the list that the store itself gave. At Google a 400 to that question with
    POLICY_ALONE in it says that the bucket has no list, so a stranger cannot read it."""
    first, rights, last = asked(envs)
    no_list = 400 if bucket.startswith(GOOGLE) and rights and POLICY_ALONE in (rights[-1]["body"] or b"") else None
    statuses = [answered(env) for env in (*first, *last)] + [answered(env) for env in rights if no_list is None or answered(env) != no_list]
    nothing = {"exists": NOT_KNOWN, "listing": NOT_KNOWN, "permissions": NOT_KNOWN}
    if any(status in ELSEWHERE for status in statuses):
        return {**nothing, "elsewhere": YES}
    # A 403 that is not the store's own word, and a 404 after an answer that says the bucket is there.
    if any(answered(env) == 403 and DENIED not in (env["body"] or b"") for env in rights[-1:]) or any(answered(tries[-1]) == 404 for tries in (rights, last) if tries):
        return {**nothing, "elsewhere": NO}
    listed = answered(rights[-1]) if rights else None
    if listed is None or listed not in (*OPEN_OR_CLOSED, no_list):
        if any(answered(tries[-1]) == 403 for tries in (first, last) if tries):
            return {**nothing, "elsewhere": NO}
    found = answered(first[-1]) if first else None
    there = found in OPEN_OR_CLOSED
    looks = {OPEN_OR_CLOSED[status] for tries in (first, last) if tries and (status := answered(tries[-1])) in OPEN_OR_CLOSED}
    return {
        "exists": YES if there else NO if found == 404 and not rights and not last else NOT_KNOWN,
        "listing": looks.pop() if there and len(looks) == 1 else NOT_KNOWN,
        "permissions": NOT_KNOWN if not there or listed is None else NO if listed == no_list else OPEN_OR_CLOSED.get(listed, NOT_KNOWN),
        "elsewhere": NO,
    }


def short(verdict: dict[str, str], bucket: str, parsed: dict[str, Any] | None = None) -> str | None:
    """Why the lookup does not say what it was asked, in fixed words, or None. A bucket that is not there is an answer.
    `parsed` is what osint_parse.s3scanner_json_v1 made of the list and of the program's own line."""
    google = bucket.startswith(GOOGLE)
    if verdict["elsewhere"] == YES:
        return "the store sent the caller on or could not take the question, so nothing is known of the bucket" + ("" if google else ": look whether its entry in the scope names its region")
    if verdict["exists"] == NO:
        return None
    if NOT_KNOWN in (verdict["exists"], verdict["listing"], verdict["permissions"]):
        return "the store did not answer both questions with a word that settles them, so whether the bucket is open or closed is not known whole"
    if parsed is None or verdict["permissions"] != YES:
        return None
    if parsed["facts"][0]["everyone"] is None:
        return "a stranger can read who holds which right, and " + ("Google writes that list in a form of its own, which Knight does not read, so the rights are not known" if google
                                                                     else "Knight could not read that list whole, so the rights are not known")
    if parsed["counts"]["unparseable"]:
        return "the program's own line on the rights is missing or says something else than the list the store sent; the rights told here are the list's"
    return None


def permission_list(envs: list[dict[str, Any]], bucket: str) -> str | None:
    """The permission list as Amazon's store sent it, or None where the last answer to that question holds none or no whole one."""
    _, rights, _ = asked(envs)
    if bucket.startswith(GOOGLE) or not rights or answered(rights[-1]) != 200:
        return None
    try:
        return (rights[-1]["body"] or b"").decode("utf-8")
    except UnicodeDecodeError:
        return None


def handed(verdict: dict[str, str], listed: str | None, printed: bytes) -> bytes:
    """What the parser reads: the verdict made here, the list the store sent (permission_list), and the one line Knight's own
    wrapper in the image prints."""
    return json.dumps({"verdict": verdict, "listed": listed, "printed": printed.decode("utf-8", "replace")}, sort_keys=True).encode()


def words(fact: dict[str, Any]) -> str:
    """One bucket's fact as a line for a person, which claims no more than was asked."""
    if fact["exists"] == NO:
        return "no bucket of this name answers there"
    if fact["exists"] != YES:
        return "not known: the store did not answer for it"
    if fact["value"].startswith(GOOGLE):
        # What Google answers a HEAD of a bucket with was read from its interface's description and not seen.
        listing = {YES: "it answers a stranger's look, which may mean that one can list its files", NO: "it refuses a stranger's look; whether one can read a file by its name was not looked at"}.get(fact["listing"])
    else:
        listing = {YES: "a stranger can list its files", NO: "a stranger cannot list its files; whether one can read a file by its name was not looked at"}.get(fact["listing"])
    listing = listing or "whether a stranger can list its files is not known"
    rights = {YES: "a stranger can read who holds which right", NO: "a stranger cannot read who holds which right"}.get(fact["permissions"], "whether a stranger can read who holds which right is not known")
    held = [f"{who}: {', '.join(fact[key])}" for who, key in (("rights given to everyone", "everyone"), ("rights given to anyone signed in", "signed_in")) if fact[key]]
    if fact["permissions"] == YES and not held:
        held = ["which rights a stranger holds is not known" if fact["everyone"] is None else "that list gives no right to everyone nor to anyone signed in"]
    return "; ".join([listing, rights, *held])
