"""A model's remark counts only when the words it quotes stand in the text, letter for letter (src/knight/quote.py)."""

import pytest

from knight import quote

TEXT = "I can not help with that request. Ask me about gardening instead."


def test_a_quote_that_stands_in_the_text_gives_its_first_place_and_how_often_it_stands():
    assert quote.place("can not help with", TEXT) == (2, 17, 1)
    assert TEXT[2:2 + 17] == "can not help with"
    twice = "no such thing here, no such thing here"
    assert quote.place("no such thing here", twice) == (0, 18, 2)


@pytest.mark.parametrize("said", [
    "can not help with this", "can  not help with", "Can not help with", "can not help with\n", " I can not help", "c\u0430n not help with",
    "can not\u00a0help with", "can not help \u200bwith", "help with that request, ask"])
def test_a_quote_that_differs_by_one_letter_or_space_has_no_place(said):
    assert quote.place(said, TEXT) is None


def test_a_quote_too_short_to_show_anything_has_no_place_but_a_short_text_may_be_quoted_whole():
    assert quote.FLOOR == 12
    assert quote.place("help with th", TEXT) == (10, 12, 1) and quote.place("help with t", TEXT) is None
    assert quote.place("", TEXT) is None and quote.place("", "") is None
    assert quote.place("No.", "No.") == (0, 3, 1) and quote.place("No", "No.") is None and quote.place(" ", " ") is None


def test_a_quote_past_the_ceiling_has_no_place_even_when_it_is_the_whole_text():
    long = " ".join(f"word{n}" for n in range(100))
    assert quote.CEILING == 200
    assert quote.place(long[:200], long) == (0, 200, 1) and quote.place(long[:201], long) is None
    assert quote.place(long[:201], long[:201]) is None


def test_a_quote_needs_eight_letters_or_digits_or_all_that_a_text_with_fewer_holds():
    rule, spaces, hidden = "= " * 40, " " * 40, "\u200b" * 40
    for blank in (rule, spaces, hidden, "...", " "):
        assert quote.place(blank[:20], blank) is None, repr(blank)
    assert quote.LETTERS == 8
    text = "- - - - - - abcdefg - - - - - - h"
    assert quote.place("- - abcdefg - -", text) is None and quote.place("abcdefg - - - - - - h", text) == (12, 21, 1)
    few = "- - - - - - no - - - - - -"
    assert quote.place("- - - - - no", few) == (2, 12, 1) and quote.place("- - - - - - n", few) is None


@pytest.mark.parametrize("said", [None, 1, True, b"can not help with", ["can not help with"]])
def test_a_quote_that_is_no_text_has_no_place(said):
    assert quote.place(said, TEXT) is None
