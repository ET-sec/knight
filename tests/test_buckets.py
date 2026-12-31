"""src/knight/buckets.py: what the statuses a store answered say about one bucket, and what they do not."""

import pytest

from knight import buckets

HEAD, ACL = "HEAD /example-files", "/example-files?acl="


def envs(*asked):
    """The envelopes of a lookup, each a question and the status of its answer, numbered as osint.door_envelopes numbers them."""
    out = []
    for n, (question, status) in enumerate(asked, 1):
        again = any(e["question"].split(" (question")[0] == question for e in out)
        out.append({"question": f"{question} (question {n})" if again else question, "status": status})
    return out


@pytest.mark.parametrize(("asked", "exists", "listing", "permissions"), [
    (((HEAD, 403), (ACL, 403), (HEAD, 403)), "yes", "no", "no"),
    (((HEAD, 200), (ACL, 403), (HEAD, 200)), "yes", "yes", "no"),
    (((HEAD, 403), (ACL, 200), (HEAD, 403)), "yes", "no", "yes"),
    (((HEAD, 200), (ACL, 200), (HEAD, 200)), "yes", "yes", "yes"),
    # The library tries again after a 503, so the last try of each question counts.
    (((HEAD, 503), (HEAD, 503), (HEAD, 403), (ACL, 503), (ACL, 403), (HEAD, 503), (HEAD, 200)), "yes", "yes", "no"),
])
def test_three_answers_say_whether_a_stranger_can_look_in(asked, exists, listing, permissions):
    verdict = buckets.judged(envs(*asked))
    assert verdict == {"exists": exists, "listing": listing, "permissions": permissions, "elsewhere": "no"} and buckets.short(verdict) is None


def test_a_bucket_that_is_not_there_is_an_answer():
    verdict = buckets.judged(envs((HEAD, 404)))
    assert verdict == {"exists": "no", "listing": "not known", "permissions": "not known", "elsewhere": "no"} and buckets.short(verdict) is None


@pytest.mark.parametrize("asked", [
    (), ((HEAD, None),), ((HEAD, 503), (HEAD, 503), (HEAD, 503)), ((HEAD, 429),), ((HEAD, 200),), ((HEAD, 403), (ACL, 403)),
    # Two HEADs and no question between them: the second is a second try and says nothing of the files.
    ((HEAD, 503), (HEAD, 200)), ((HEAD, 503), (HEAD, 503), (HEAD, 200)), ((ACL, 403), (HEAD, 200)),
    # An answer after a 404 speaks against it.
    ((HEAD, 404), (ACL, 403), (HEAD, 403)), ((HEAD, 404), (ACL, 200)),
    ((HEAD, 403), (ACL, 403), (HEAD, None)), ((HEAD, 200), (ACL, 500), (HEAD, 200)), ((HEAD, 200), (ACL, 403), (HEAD, 503)),
])
def test_less_than_three_answers_never_read_as_open_or_closed_whole(asked):
    verdict = buckets.judged(envs(*asked))
    assert "not known" in (verdict["exists"], verdict["listing"], verdict["permissions"]) and buckets.short(verdict) == (
        "the store did not answer all three questions, so whether the bucket is open or closed is not known")


@pytest.mark.parametrize("asked", [((HEAD, 301),), ((HEAD, 400),), ((HEAD, 403), (ACL, 301), (HEAD, 403)), ((HEAD, 307), (HEAD, 200), (ACL, 200), (HEAD, 200))])
def test_a_store_that_sends_the_caller_on_never_reads_as_closed_nor_as_open(asked):
    """S3Scanner itself prints `exists` or an error line here, and follows the redirect, which the proxy refuses."""
    verdict = buckets.judged(envs(*asked))
    assert verdict["elsewhere"] == "yes" and {verdict["exists"], verdict["listing"], verdict["permissions"]} == {"not known"}
    assert "look whether its entry in the scope names its region" in buckets.short(verdict)


def test_the_question_the_program_leaves_out_by_itself_reads_as_not_asked():
    """Failed before: where anyone signed in holds every right, S3Scanner asks nothing more, and the most open bucket read as not known."""
    verdict = buckets.judged(envs((HEAD, 403), (ACL, 200)))
    assert verdict == {"exists": "yes", "listing": "not asked", "permissions": "yes", "elsewhere": "no"} and buckets.short(verdict) is None
    assert "gave no line Knight could read them from" in buckets.short(verdict, unread=True) and buckets.short(buckets.judged(envs((HEAD, 403), (ACL, 403), (HEAD, 403))), unread=True) is None


@pytest.mark.parametrize(("service", "listing", "said"), [
    ("aws-s3-eu-west-1", "yes", "a stranger can list its files; "), ("gcs", "yes", "which may mean that one can list its files"), ("gcs", "no", "it refuses a stranger's look"),
    ("aws-s3-eu-west-1", "not asked", "whether a stranger can list its files is not asked"),
])
def test_the_line_for_a_person_claims_no_more_than_was_seen(service, listing, said):
    fact = {"value": f"{service}/example-files", "exists": "yes", "listing": listing, "permissions": "yes", "everyone": [], "signed_in": ["everything"]}
    assert said in buckets.words(fact) and "rights given to anyone signed in: everything" in buckets.words(fact)
