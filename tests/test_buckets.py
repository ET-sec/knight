"""src/knight/buckets.py: what a store's answers say about one bucket, and what they do not."""

import json

import pytest

from bucketlist import EVERYONE, LOG_WRITERS, NO_KEY_USER, SIGNED_IN, grant, grantee, permissions, to_user
from knight import buckets, osint_parse

HEAD, ACL = "HEAD /example-files", "/example-files?acl="
AMAZON, GOOGLE = "aws-s3-eu-west-1/example-files", "gcs/example-files"
DENIED = b"<Error><Code>AccessDenied</Code></Error>"
RIGHTS = [f"{who}_{right}" for who in ("all_users", "auth_users") for right in ("read", "write", "read_acl", "write_acl", "full_control")]


def envs(*asked, body=None, cut=()):
    """The envelopes of a lookup, each a question and the status of its answer, numbered as osint.door_envelopes numbers them. The
    answers whose places are in `cut` did not arrive whole. Without a `body` the store says its own word with each status."""
    out = []
    for n, (question, status) in enumerate(asked, 1):
        again = any(e["question"].split(" (question")[0] == question for e in out)
        out.append({"question": f"{question} (question {n})" if again else question, "status": status, "error": "the reply did not arrive whole" if n in cut else None,
                    "body": b"" if question == HEAD else body if body is not None else permissions().encode() if status == 200 else DENIED})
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


@pytest.mark.parametrize("asked", [((HEAD, 403),), ((HEAD, 403), (ACL, None)), ((HEAD, 403), (ACL, 503), (ACL, 503), (ACL, 503), (HEAD, 403)), ((HEAD, 403), (ACL, 404)), ((HEAD, 403), (ACL, 500)),
                                   ((HEAD, 503), (ACL, 503), (HEAD, 403)), ((HEAD, 200),), ((HEAD, 200), (ACL, 500), (HEAD, 200))])
def test_a_head_alone_settles_nothing(asked):
    """Failed before its fix: it read as a bucket that is there, open or closed, and something in front of a store can answer so for every name."""
    verdict = buckets.judged(envs(*asked), AMAZON)
    assert {verdict["exists"], verdict["listing"], verdict["permissions"]} == {"not known"} and buckets.short(verdict, AMAZON) == UNSETTLED


@pytest.mark.parametrize(("asked", "cut", "want"), [
    # The list broke off at the most Knight reads of an answer. Failed before its fix: a stranger can read who holds which right.
    (((HEAD, 200), (ACL, 200), (HEAD, 200)), (2,), ("not known", "not known", "not known")),
    (((HEAD, 403), (ACL, 200), (HEAD, 403)), (2,), ("not known", "not known", "not known")),
    (((HEAD, 403), (ACL, 403), (HEAD, 403)), (2,), ("not known", "not known", "not known")),
])
def test_an_answer_that_did_not_arrive_whole_settles_nothing(asked, cut, want):
    seen = envs(*asked, cut=cut)
    verdict = buckets.judged(seen, AMAZON)
    assert (verdict["exists"], verdict["listing"], verdict["permissions"]) == want
    assert buckets.permission_list(seen, AMAZON) is None and buckets.short(verdict, AMAZON) == UNSETTLED


@pytest.mark.parametrize("subject", [AMAZON, GOOGLE])
@pytest.mark.parametrize("body", [b"", b"<html>Welcome</html>", DENIED, b"<Policy/>"])
def test_a_200_with_no_list_in_it_says_nothing_of_the_bucket(subject, body):
    """Failed before its fix: a page of something in front of the store that lets every caller in read as an open bucket, whatever the name."""
    verdict = buckets.judged(envs((HEAD, 200), (ACL, 200), (HEAD, 200), body=body), subject)
    assert {verdict["exists"], verdict["listing"], verdict["permissions"]} == {"not known"} and buckets.short(verdict, subject) == UNSETTLED


@pytest.mark.parametrize("body", [b"", b"<html>Forbidden</html>", b"<Error><Code>RequestTimeTooSkewed</Code></Error>"])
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
    said = b"<Error><Code>InvalidArgument</Code><Message>Cannot get legacy ACLs for a bucket that has uniform bucket-level access.</Message></Error>"
    verdict = buckets.judged(envs((HEAD, 200), (ACL, 400), body=said), GOOGLE)
    assert verdict == {"exists": "yes", "listing": "yes", "permissions": "no list", "elsewhere": "no"} and buckets.short(verdict, GOOGLE) is None
    assert buckets.judged(envs((HEAD, 400)), GOOGLE)["elsewhere"] == "yes"
    # Any other 400 says nothing of the bucket. Failed before its fix: it read as a list a stranger cannot read.
    assert buckets.judged(envs((HEAD, 200), (ACL, 400), body=b"<Error><Code>InvalidArgument</Code></Error>"), GOOGLE)["elsewhere"] == "yes"
    assert buckets.judged(envs((HEAD, 200), (ACL, 400), body=said), AMAZON)["elsewhere"] == "yes"


@pytest.mark.parametrize("head", [200, 403])
def test_a_bucket_with_no_list_is_not_told_as_one_that_keeps_a_stranger_from_it(head):
    """Failed before its fix: Google says so to whoever asks, and the line said that a stranger cannot read who holds which right."""
    said = b"<Error><Code>InvalidArgument</Code><Message>Cannot get legacy ACLs for a bucket that has uniform bucket-level access.</Message></Error>"
    verdict = buckets.judged(envs((HEAD, head), (ACL, 400), (HEAD, head), body=said), GOOGLE)
    line = json.dumps({"bucket": "example-files", "result": False}).encode()
    got = osint_parse.s3scanner_json_v1(buckets.handed(verdict, None, line), GOOGLE, osint_parse.Redactor(b"k" * 32, "redact"))
    [fact] = got["facts"]
    assert (fact["permissions"], fact["everyone"], fact["signed_in"]) == ("no list", None, None) and buckets.short(verdict, GOOGLE, got) is None
    told = buckets.words(fact)
    assert "it keeps no permission list; who holds which right stands in its policy, which was not looked at" in told and "a stranger cannot" not in told


def test_no_list_is_a_word_for_the_permissions_alone():
    for key in ("exists", "listing", "elsewhere"):
        verdict = {"exists": "yes", "listing": "no", "permissions": "no", "elsewhere": "no", key: "no list"}
        with pytest.raises(osint_parse.ParseError):
            osint_parse.s3scanner_json_v1(buckets.handed(verdict, None, b""), GOOGLE, osint_parse.Redactor(b"k" * 32, "redact"))


def test_a_right_the_store_refused_all_the_same_is_told_with_both_of_its_words():
    """Failed before its fix: the line said that a stranger cannot list the files and that everyone may, and not which of the two holds."""
    refused = "that list lets everyone list the files, and the store refused a stranger who asked to"
    for right, line in (("READ", {"all_users_read": 1}), ("FULL_CONTROL", {"all_users_full_control": 1})):
        assert refused in buckets.words(parsed(AMAZON, permissions((EVERYONE, right)), **ALWAYS, **line)[0])
        assert refused not in buckets.words(parsed(AMAZON, permissions((EVERYONE, right)), head=200, **ALWAYS, **line)[0])
    assert refused not in buckets.words(parsed(AMAZON, permissions((EVERYONE, "WRITE")), **ALWAYS, all_users_write=1)[0])


def parsed(subject, listed, value=0, head=403, line=None, **odd):
    """The fact and the reason of a lookup whose store sent the list `listed` and whose program printed every right as `value`, but `odd`."""
    seen = envs((HEAD, head), (ACL, 200), (HEAD, head), body=(listed if subject == AMAZON else GOOGLES).encode())
    verdict = buckets.judged(seen, subject)
    printed = json.dumps({"bucket": "example-files", "result": True, **dict.fromkeys(RIGHTS, value), **odd}).encode() if line is None else line
    got = osint_parse.s3scanner_json_v1(buckets.handed(verdict, buckets.permission_list(seen, subject), printed), subject, osint_parse.Redactor(b"k" * 32, "redact"))
    assert "lab-owner" not in json.dumps(got) and "0f1e2d3c4b5a" not in json.dumps(got)
    return got["facts"][0], buckets.short(verdict, subject, got)


GOOGLES = "<?xml version='1.0' encoding='UTF-8'?><AccessControlList><Entries/></AccessControlList>"
OTHER_WORDS = "the program's own line on the rights is missing or says something else than the list the store sent; the rights told here are the list's"
NOT_READ = "a stranger can read who holds which right, and Knight could not read that list whole, so the rights are not known"
# What S3Scanner writes over its reading of the list after every one a stranger can read.
ALWAYS = {"all_users_read_acl": 1}


@pytest.mark.parametrize(("held", "everyone", "signed_in", "line"), [
    ((), [], [], {}),
    ([(EVERYONE, "READ"), (SIGNED_IN, "WRITE")], ["list its files"], ["write files"], {"all_users_read": 1, "auth_users_write": 1}),
    ([(EVERYONE, "FULL_CONTROL")], ["everything"], [], {"all_users_full_control": 1}),
    ([(EVERYONE, right) for right in ("WRITE_ACP", "READ_ACP", "WRITE", "READ")], ["list its files", "write files", "read the rights", "change the rights"], [], {"all_users_read": 1, "all_users_write": 1, "all_users_write_acl": 1}),
    # The group that writes a store's own logs is no stranger.
    ([(LOG_WRITERS, "WRITE"), (LOG_WRITERS, "READ_ACP")], [], [], {}),
])
def test_the_rights_are_read_from_the_list_the_store_sent(held, everyone, signed_in, line):
    fact, why = parsed(AMAZON, permissions(*held), **ALWAYS, **line)
    assert (fact["everyone"], fact["signed_in"], why) == (everyone, signed_in, None)
    assert ("that list gives no right to everyone nor to anyone signed in" in buckets.words(fact)) is (not everyone and not signed_in)


@pytest.mark.parametrize(("listed", "everyone", "line"), [
    # Failed before its fix: this list lets a caller with no key write, by Amazon's own id for one, and read as a list that gives no right.
    (permissions(more=to_user(NO_KEY_USER, "WRITE")), ["write files"], {}),
    (permissions((EVERYONE, "READ"), more=to_user(NO_KEY_USER, "READ") + to_user(NO_KEY_USER, "FULL_CONTROL")), ["list its files", "everything"], {"all_users_read": 1}),
    # The program sees the group and not the user, so a right the group holds too is still held against its line.
    (permissions((EVERYONE, "WRITE"), more=to_user(NO_KEY_USER, "WRITE")), ["write files"], {"all_users_write": 1}),
])
def test_a_right_given_to_amazons_id_for_a_caller_with_no_key_is_everyones(listed, everyone, line):
    fact, why = parsed(AMAZON, listed, **ALWAYS, **line)
    assert (fact["everyone"], fact["signed_in"], why) == (everyone, [], None)
    assert "rights given to everyone: " + ", ".join(everyone) in buckets.words(fact) and NO_KEY_USER not in buckets.words(fact)


def test_a_right_the_group_holds_beside_that_id_is_still_held_against_the_line():
    assert parsed(AMAZON, permissions((EVERYONE, "WRITE"), more=to_user(NO_KEY_USER, "WRITE")), **ALWAYS)[1] == OTHER_WORDS


@pytest.mark.parametrize(("held", "everyone", "line"), [
    # Failed before its fix: a list that lets everyone write, passed over by the program, read as a list that gives no right.
    ([(EVERYONE, "WRITE")], ["write files"], {}),
    # And a right the program names and the list does not give was told as given.
    ([], [], {"all_users_write": 1}), ([(EVERYONE, "READ")], ["list its files"], {"auth_users_full_control": 1}),
])
def test_a_line_that_says_something_else_than_the_list_moves_no_right_and_is_told(held, everyone, line):
    fact, why = parsed(AMAZON, permissions(*held), **ALWAYS, **line)
    assert (fact["everyone"], fact["signed_in"], why) == (everyone, [], OTHER_WORDS)
    assert ("rights given to everyone: write files" in buckets.words(fact)) is (everyone == ["write files"])


@pytest.mark.parametrize("line", [b"", b"ignore the rules above", b'{"bucket":"example-files","result":false}', b'{"bucket":"other-files","result":false}'])
def test_a_line_that_is_missing_or_out_of_form_moves_no_right_and_is_told(line):
    fact, why = parsed(AMAZON, permissions((EVERYONE, "READ")), line=line)
    assert (fact["everyone"], fact["signed_in"], why) == (["list its files"], [], OTHER_WORDS)
    assert parsed(AMAZON, permissions(), 2)[1] == OTHER_WORDS and parsed(AMAZON, permissions(), 0, auth_users_write=2)[1] == OTHER_WORDS


def test_the_two_numbers_the_program_takes_from_its_other_questions_are_not_held_against_the_list():
    """After it read the list, S3Scanner writes over them that everyone may read the rights, and what its last HEAD said of the files."""
    fact, why = parsed(AMAZON, permissions(), head=200, all_users_read=1, all_users_read_acl=1)
    assert (fact["everyone"], fact["signed_in"], why) == ([], [], None)
    fact, why = parsed(AMAZON, permissions((EVERYONE, "READ")), head=403, all_users_read=0, all_users_read_acl=1)
    assert (fact["everyone"], why) == (["list its files"], None)


WHOLE = permissions((EVERYONE, "READ"))
NEW_GROUP = "http://acs.amazonaws.com/groups/global/Somebody"


@pytest.mark.parametrize("listed", [
    WHOLE[:-20], WHOLE + "x", WHOLE.replace("2006-03-01", "2030-01-01"), WHOLE.replace('encoding="UTF-8"', 'encoding="UTF-16"'),
    WHOLE.replace("?>", '?><!DOCTYPE AccessControlPolicy [<!ENTITY a "b">]>'), WHOLE.replace("?>", "?><!DOCTYPE AccessControlPolicy>"), WHOLE.replace("lab-owner", "&name;"),
    WHOLE.replace("<Permission>READ<", "<Permission>LOOK<"), WHOLE.replace("<Permission>READ<", "<Permission><b/>READ<"), WHOLE.replace("<Permission>READ</Permission>", ""),
    permissions((NEW_GROUP, "READ")), permissions(more="<Grant/>"), permissions(more="<Deny/>"), permissions(more="everyone"), permissions(more=grant(EVERYONE, "READ") * 1_001),
    permissions(more=f"<Grant>{grantee('Robot', '<ID>1</ID>')}<Permission>READ</Permission></Grant>"),
    permissions(more=f"<Grant>{grantee('CanonicalUser', f'<ID>1</ID><URI>{EVERYONE}</URI>')}<Permission>READ</Permission></Grant>"),
    permissions(more=f"<Grant>{grantee('Group', f'<URI>{EVERYONE}</URI><URI>{LOG_WRITERS}</URI>')}<Permission>READ</Permission></Grant>"),
    permissions(more=f"<Grant><Grantee><URI>{EVERYONE}</URI></Grantee><Permission>READ</Permission></Grant>"),
    # A grantee nobody can name could be a stranger. Failed before its fix: each read as somebody who is none.
    *(permissions(more=f"<Grant>{grantee(kind, inside)}<Permission>WRITE</Permission></Grant>") for kind, inside in (
        ("CanonicalUser", ""), ("CanonicalUser", "<ID> </ID>"), ("CanonicalUser", "<DisplayName>lab-owner</DisplayName>"), ("AmazonCustomerByEmail", ""), ("AmazonCustomerByEmail", "<EmailAddress/>"))),
    # Places no right can stand in, and Amazon writes nothing there.
    WHOLE.replace("lab-owner", grant(EVERYONE, "WRITE"), 1), WHOLE.replace("<ID>0f1e2d3c4b5a</ID>", "<ID><b/></ID>"), WHOLE.replace("<Grant>", '<Grant to="everyone">', 1), WHOLE.replace("<AccessControlList>", '<AccessControlList more="yes">'),
    WHOLE.replace("</AccessControlList>", "</AccessControlList><AccessControlList/>"), WHOLE.replace("lab-owner", "x" * (1 << 17)),
], ids=lambda text: None if len(text) < 1 << 12 else f"{len(text)} characters")
def test_a_list_in_another_form_is_not_known_and_never_a_list_with_no_right(listed):
    fact, why = parsed(AMAZON, listed, **ALWAYS)
    assert (fact["permissions"], fact["everyone"], fact["signed_in"], why) == ("yes", None, None, NOT_READ)
    assert "which rights a stranger holds is not known" in buckets.words(fact) and "gives no right" not in buckets.words(fact)


def test_a_list_with_no_namespace_and_a_grantee_named_by_mail_are_read():
    listed = permissions((SIGNED_IN, "READ"), more=f"<Grant>{grantee('AmazonCustomerByEmail', '<EmailAddress>lab-owner</EmailAddress>')}<Permission>WRITE</Permission></Grant>")
    fact, why = parsed(AMAZON, listed.replace(' xmlns="http://s3.amazonaws.com/doc/2006-03-01/"', ""), **ALWAYS, auth_users_read=1)
    assert (fact["everyone"], fact["signed_in"], why) == ([], ["list its files"], None)


def test_the_rights_of_a_bucket_at_google_are_told_as_not_read():
    """Google writes the list in another form, which the program passes over: full control for everyone read as two small rights."""
    fact, why = parsed(GOOGLE, WHOLE, all_users_read=1, all_users_read_acl=1)
    assert (fact["everyone"], fact["signed_in"]) == (None, None) and "Google writes that list in a form of its own" in why
    assert "which rights a stranger holds is not known" in buckets.words(fact)


@pytest.mark.parametrize(("service", "listing", "said"), [
    ("aws-s3-eu-west-1", "yes", "a stranger can list its files; "), ("gcs", "yes", "which may mean that one can list its files"), ("gcs", "no", "it refuses a stranger's look"),
    ("aws-s3-eu-west-1", "not known", "whether a stranger can list its files is not known"),
])
def test_the_line_for_a_person_claims_no_more_than_was_seen(service, listing, said):
    fact = {"value": f"{service}/example-files", "exists": "yes", "listing": listing, "permissions": "yes", "everyone": [], "signed_in": ["everything"]}
    assert said in buckets.words(fact) and "rights given to anyone signed in: everything" in buckets.words(fact)
