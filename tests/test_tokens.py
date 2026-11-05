"""knightd's capability tokens: each client kind reaches exactly its verbs.

The operator's token is 32 random bytes made new each epoch and kept in `run/operator.token`; loop tokens are issued
in memory for the epoch, and a request with no token is a viewer. A request is checked in a fixed order: its token,
then its verb against its kind's set, then presence for a verb that adds or repeats work (only an operator at the
terminal gives it), then whether the verb is built yet.
"""

from __future__ import annotations

import os
import stat

import pytest

from knight import paths, tokens

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

EVERY_VERB = sorted({verb for verbs in tokens.VERBS.values() for verb in verbs})


def refusal(tok: tokens.Tokens, token: str | None, verb: str, presence: str | None = None) -> str | None:
    """The reason code `tok` refuses the request with, or None when it lets it through."""
    try:
        tok.check(token, verb, presence)
    except tokens.Refused as exc:
        return exc.code
    return None


def test_each_client_kind_has_exactly_its_verbs():
    assert tokens.VERBS == {
        "operator": {"submit", "status", "pause", "continue", "purge", "cancel", "escalate", "dlq_retry"},
        "loop": {"submit", "status", "plan"},
        "viewer": {"status"},
    }
    assert tokens.PRESENCE == {"continue", "escalate", "dlq_retry"}
    assert tokens.NOT_BUILT == {"cancel", "escalate", "dlq_retry", "plan"}
    tok = tokens.Tokens(1)
    given = {"operator": tok.operator, "loop": tok.issue("loop"), "viewer": None}
    for kind, token in given.items():
        assert tok.kind(token) == kind
        for verb in EVERY_VERB:
            presence = "terminal" if verb in tokens.PRESENCE else None
            found = refusal(tok, token, verb, presence)
            if verb not in tokens.VERBS[kind]:
                assert found == "verb_not_allowed", (kind, verb)
            elif verb in tokens.NOT_BUILT:
                assert found == "not_built", (kind, verb)
            else:
                assert found is None, (kind, verb)
    # Only loop tokens are issued; the operator's is the one file, and a viewer needs none.
    for kind in ("operator", "viewer", "admin"):
        with pytest.raises(tokens.TokenError):
            tok.issue(kind)
    # A token knightd never gave out is no kind at all, whatever it looks like.
    assert refusal(tok, "0" * 64, "status") == "token_unknown"
    assert refusal(tok, tok.operator.upper(), "status") == "token_unknown"
    assert refusal(tok, 7, "status") == "token_unknown"  # type: ignore[arg-type]
    assert refusal(tok, None, "no_such_verb") == "verb_not_allowed"


def test_a_token_from_an_older_epoch_is_unknown():
    folder = paths.private_dir(paths.home() / "run")
    first = tokens.Tokens(1, folder)
    written = folder / "operator.token"
    assert written.read_text(encoding="ascii").strip() == first.operator
    assert len(first.operator) == 64 and int(first.operator, 16) >= 0
    found = os.lstat(written)
    assert stat.S_IMODE(found.st_mode) == 0o600 and found.st_uid == os.geteuid()
    loop = first.issue("loop")
    assert first.kind(first.operator) == "operator" and first.kind(loop) == "loop"
    second = tokens.Tokens(2, folder)
    assert second.operator != first.operator
    assert written.read_text(encoding="ascii").strip() == second.operator
    for old in (first.operator, loop):
        assert refusal(second, old, "status") == "token_unknown"
        assert refusal(second, old, "submit") == "token_unknown"
    assert refusal(second, second.operator, "submit") is None


def test_presence_is_accepted_only_from_an_operator_at_a_terminal():
    tok = tokens.Tokens(3)
    operator, loop = tok.operator, tok.issue("loop")
    for verb in sorted(tokens.PRESENCE):
        for presence in (None, "", "passkey", "Terminal", "Signed", 1):
            assert refusal(tok, operator, verb, presence) == "presence_required", (verb, presence)  # type: ignore[arg-type]
        # Presence comes before not_built, so escalate and dlq_retry ask for it first. A signed statement is presence
        # too, from the operator alone.
        expected = "not_built" if verb in tokens.NOT_BUILT else None
        for presence in ("terminal", "signed"):
            assert refusal(tok, operator, verb, presence) == expected, (verb, presence)
            # The loop and a viewer never reach presence: their kind lacks the verb.
            assert refusal(tok, loop, verb, presence) == "verb_not_allowed"
            assert refusal(tok, None, verb, presence) == "verb_not_allowed"
    # A verb that needs no presence ignores it.
    assert refusal(tok, loop, "submit", "terminal") is None


def test_purge_is_the_operators_alone_and_needs_no_presence():
    """Failed before its change: no kind could ask purge. It only takes work away,
    from an engagement already closed, so it needs no presence; a loop and a viewer may not ask it."""
    assert "purge" in tokens.VERBS["operator"]
    assert "purge" not in tokens.PRESENCE and "purge" not in tokens.NOT_BUILT
    tok = tokens.Tokens(4)
    for presence in (None, "terminal"):
        assert refusal(tok, tok.operator, "purge", presence) is None
    assert tok.check(tok.operator, "purge") == "operator"
    for token in (tok.issue("loop"), None):
        assert refusal(tok, token, "purge") == "verb_not_allowed"
