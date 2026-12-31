"""src/knight/buckets.py: what a store's answers say about one bucket, and what they do not."""

import json

import pytest

from knight import buckets, osint_parse

HEAD, ACL = "HEAD /example-files", "/example-files?acl="
AMAZON, GOOGLE = "aws-s3-eu-west-1/example-files", "gcs/example-files"
DENIED = b"<Error><Code>AccessDenied</Code></Error>"
RIGHTS = [f"{who}_{right}" for who in ("all_users", "auth_users") for right in ("read", "write", "read_acl", "write_acl", "full_control")]


def envs(*asked, body=DENIED):
    """The envelopes of a lookup, each a question and the status of its answer, numbered as osint.door_envelopes numbers them."""
    out = []
    for n, (question, status) in enumerate(asked, 1):
        again = any(e["question"].split(" (question")[0] == question for e in out)
        out.append({"question": f"{question} (question {n})" if again else question, "status": status, "body": b"" if question == HEAD else body})
    return out


@pytest.mark.parametrize(("asked", "listing", "permissions"), [
    (((HEAD, 403), (ACL, 403), (HEAD, 403)), "no", "no"),
    (((HEAD, 200), (ACL, 403), (HEAD, 200)), "yes", "no"),
    (((HEAD, 403), (ACL, 200), (HEAD, 403)), "no", "yes"),
    (((HEAD, 200), (ACL, 200), (HEAD, 200)), "yes", "yes"),
    # The library tries again after a 503, so the last try of each question counts.
    (((HEAD, 503), (HEAD, 503), (HEAD, 403), (ACL, 503), (ACL, 403), (HEAD, 503), (HEAD, 403)), "no", "no"),
    # Both HEADs are one question, so one answer to it is enough. S3Scanner leaves the second out where anyone signed in holds every
    # right, and before this the most open bucket there is read as not known.
    (((HEAD, 403), (ACL, 200)), "no", "yes"),
    (((HEAD, 200), (ACL, 403), (HEAD, 503)), "yes", "no"),
])
def test_an_answer_to_both_questions_says_whether_a_stranger_can_look_in(asked, listing, permissions):
    verdict = buckets.judged(envs(*asked), AMAZON)
    assert verdict == {"exists": "yes", "listing": listing, "permissions": permissions, "elsewhere": "no"} and buckets.short(verdict, AMAZON) is None


def test_a_bucket_that_is_not_there_is_an_answer():
    verdict = buckets.judged(envs((HEAD, 404)), AMAZON)
    assert verdict == {"exists": "no", "listing": "not known", "permissions": "not known", "elsewhere": "no"} and buckets.short(verdict, AMAZON) is None


UNSETTLED = "the store did not answer both questions with a word that settles them, so whether the bucket is open or closed is not known whole"


@pytest.mark.parametrize("asked", [
    (), ((HEAD, None),), ((HEAD, 503), (HEAD, 503), (HEAD, 503)), ((HEAD, 429),), ((HEAD, 200),), ((HEAD, 503), (HEAD, 200)), ((ACL, 403), (HEAD, 200)),
    # An answer after a 404 speaks against it, and so does one HEAD against the other. Failed before: the last HEAD won.
    ((HEAD, 404), (ACL, 403), (HEAD, 403)), ((HEAD, 404), (ACL, 200)), ((HEAD, 200), (ACL, 403), (HEAD, 403)), ((HEAD, 403), (ACL, 403), (HEAD, 200)),
    ((HEAD, 200), (ACL, 500), (HEAD, 200)), ((HEAD, 200), (ACL, None)), ((HEAD, 200), (ACL, 403), (HEAD, 404)), ((HEAD, 403), (ACL, 404)),
])
def test_an_answer_that_is_lost_or_speaks_against_another_never_reads_as_a_whole_one(asked):
    verdict = buckets.judged(envs(*asked), AMAZON)
    assert "not known" in (verdict["exists"], verdict["listing"], verdict["permissions"]) and buckets.short(verdict, AMAZON) == UNSETTLED


@pytest.mark.parametrize("body", [b"", None, b"<html>Forbidden</html>", b"<Error><Code>RequestTimeTooSkewed</Code></Error>"])
def test_a_403_that_is_not_the_stores_own_no_says_nothing_of_the_bucket(body):
    """Failed before: something in front of the store that turns the caller away read as a closed bucket, whatever the name."""
    verdict = buckets.judged(envs((HEAD, 403), (ACL, 403), (HEAD, 403), body=body), AMAZON)
    assert {verdict["exists"], verdict["listing"], verdict["permissions"]} == {"not known"} and buckets.short(verdict, AMAZON) == UNSETTLED


@pytest.mark.parametrize("asked", [((HEAD, 301),), ((HEAD, 400),), ((HEAD, 403), (ACL, 301), (HEAD, 403)), ((HEAD, 307), (HEAD, 200), (ACL, 200), (HEAD, 200)), ((HEAD, 200), (ACL, 400))])
def test_a_store_that_sends_the_caller_on_never_reads_as_closed_nor_as_open(asked):
    """S3Scanner itself prints `exists` or an error line here, and follows the redirect, which the proxy refuses."""
    verdict = buckets.judged(envs(*asked), AMAZON)
    assert verdict["elsewhere"] == "yes" and {verdict["exists"], verdict["listing"], verdict["permissions"]} == {"not known"}
    assert "look whether its entry in the scope names its region" in buckets.short(verdict, AMAZON) and "region" not in buckets.short(verdict, GOOGLE)


def test_a_bucket_at_google_with_no_list_of_its_own_is_no_wrong_region():
    """Failed before: Google answers the question for the list of such a bucket with a 400, and the look at the files was thrown away."""
    verdict = buckets.judged(envs((HEAD, 200), (ACL, 400)), GOOGLE)
    assert verdict == {"exists": "yes", "listing": "yes", "permissions": "no", "elsewhere": "no"} and buckets.short(verdict, GOOGLE) is None
    assert buckets.judged(envs((HEAD, 400)), GOOGLE)["elsewhere"] == "yes"


def parsed(subject, value, **odd):
    verdict = buckets.judged(envs((HEAD, 403), (ACL, 200), (HEAD, 403)), subject)
    line = json.dumps({"bucket": "example-files", "result": True, **dict.fromkeys(RIGHTS, value), **odd}).encode()
    got = osint_parse.s3scanner_json_v1(buckets.handed(verdict, line), subject, osint_parse.Redactor(b"k" * 32, "redact"))
    return got["facts"][0], buckets.short(verdict, subject, bool(got["counts"]["unparseable"]))


def test_a_right_the_program_calls_unknown_is_never_told_as_none():
    """Failed before: it prints its line after a scan that failed too, every right at 2, and the lookup was done with no right told."""
    for fact, why in (parsed(AMAZON, 2), parsed(AMAZON, 0, auth_users_write=2)):
        assert (fact["everyone"], fact["signed_in"]) == ([], []) and why.endswith("gave no line Knight could read them from, so the rights are not known")
    fact, why = parsed(AMAZON, 0, all_users_read=1)
    assert fact["everyone"] == ["list its files"] and why is None


def test_the_rights_of_a_bucket_at_google_are_told_as_not_read():
    """Failed before: the program passes over the form Google writes the list in, and full control for everyone read as two small rights."""
    fact, why = parsed(GOOGLE, 0, all_users_read=1, all_users_read_acl=1)
    assert (fact["everyone"], fact["signed_in"]) == ([], []) and "Google writes that list in a form of its own" in why


@pytest.mark.parametrize(("service", "listing", "said"), [
    ("aws-s3-eu-west-1", "yes", "a stranger can list its files; "), ("gcs", "yes", "which may mean that one can list its files"), ("gcs", "no", "it refuses a stranger's look"),
    ("aws-s3-eu-west-1", "not known", "whether a stranger can list its files is not known"),
])
def test_the_line_for_a_person_claims_no_more_than_was_seen(service, listing, said):
    fact = {"value": f"{service}/example-files", "exists": "yes", "listing": listing, "permissions": "yes", "everyone": [], "signed_in": ["everything"]}
    assert said in buckets.words(fact) and "rights given to anyone signed in: everything" in buckets.words(fact)
