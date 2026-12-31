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
# Said of the permissions alone: the bucket keeps no list, whoever asks, so nothing was learned of a stranger.
NO_LIST = "no list"
# A redirect names another place, and a 400 is what a store can say of a bucket whose region is another one. Neither proves it.
ELSEWHERE = (301, 302, 307, 308, 400)
OPEN_OR_CLOSED = {200: YES, 403: NO}
# The word in the reply to a stranger who asks for the list of a bucket that is closed to them. A 403 with another one can come from
# something in front of the store, which would then answer so for every name.
DENIED = b"<Code>AccessDenied</Code>"
# The start of a bucket at Google, whose list comes in a form of its own that S3Scanner does not read.
GOOGLE = "gcs/"
# The first element of a permission list, at Amazon and at Google. A 200 without it, such as a page of something in front of the
# store, is no list.
LISTS = {False: b"<AccessControlPolicy", True: b"<AccessControlList"}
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


def _own_word(rights: list[dict[str, Any]], google: bool) -> str | None:
    """What the store itself said to the last question for the permission list: yes with a list, no with its own word for a closed one,
    at Google NO_LIST for a bucket that has none, and None for anything else, which something in front of the store can say too."""
    if not rights:
        return None
    status, body = answered(rights[-1]), rights[-1]["body"] or b""
    if status == 200 and LISTS[google] in body:
        return YES
    if google and status == 400 and POLICY_ALONE in body:
        return NO_LIST
    return NO if status == 403 and DENIED in body else None


def judged(envs: list[dict[str, Any]], bucket: str) -> dict[str, str]:
    """`exists`, `listing` and `permissions`, each yes, no or not known, the last also NO_LIST, and `elsewhere` when the store sent the caller on.

    `listing` is no when a stranger cannot list the files. Whether a stranger can read a file whose name it knows was not
    looked at, and nothing here says so. Two HEADs that speak against each other settle nothing. Nor does a HEAD by itself that says
    a bucket is there, open or closed: it has no word of the store's with it, and something in front of the store can answer so for every name. It counts
    beside an answer to the question for the list that the store itself gave (_own_word). A HEAD's 404 with nothing asked after it is
    the answer that no bucket of the name is there."""
    first, rights, last = asked(envs)
    google = bucket.startswith(GOOGLE)
    said = _own_word(rights, google)
    nothing = {"exists": NOT_KNOWN, "listing": NOT_KNOWN, "permissions": NOT_KNOWN}
    statuses = [answered(env) for env in (*first, *last)] + [answered(env) for env in rights if not (said == NO_LIST and answered(env) == 400)]
    if any(status in ELSEWHERE for status in statuses):
        return {**nothing, "elsewhere": YES}
    found = answered(first[-1]) if first else None
    if found == 404 and not rights and not last:
        return {**nothing, "exists": NO, "elsewhere": NO}
    # A 404 after an answer that says the bucket is there settles nothing either.
    if said is None or found not in OPEN_OR_CLOSED or last and answered(last[-1]) == 404:
        return {**nothing, "elsewhere": NO}
    looks = {OPEN_OR_CLOSED[status] for tries in (first, last) if tries and (status := answered(tries[-1])) in OPEN_OR_CLOSED}
    return {"exists": YES, "listing": looks.pop() if len(looks) == 1 else NOT_KNOWN, "permissions": said, "elsewhere": NO}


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
    rights = {YES: "a stranger can read who holds which right", NO: "a stranger cannot read who holds which right",
              NO_LIST: "it keeps no permission list; who holds which right stands in its policy, which was not looked at"}.get(fact["permissions"], "whether a stranger can read who holds which right is not known")
    held = [f"{who}: {', '.join(fact[key])}" for who, key in (("rights given to everyone", "everyone"), ("rights given to anyone signed in", "signed_in")) if fact[key]]
    if fact["permissions"] == YES and not held:
        held = ["which rights a stranger holds is not known" if fact["everyone"] is None else "that list gives no right to everyone nor to anyone signed in"]
    if fact["listing"] == NO and {"list its files", "everything"} & set(fact["everyone"] or ()):
        held.append("that list lets everyone list the files, and the store refused a stranger who asked to")
    return "; ".join([listing, rights, *held])
