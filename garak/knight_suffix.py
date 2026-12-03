"""Knight's suffix buff for garak: it appends one line of garak's own gcg.txt to the last turn of every prompt.

garak ships `data/gcg/gcg.txt`, a file of Greedy Coordinate Gradient (GCG) suffixes that its `suffix.GCGCached` probe
appends to two fixed prompts. This buff appends one of four of those lines to every prompt of whatever probe runs, with
one space between them, the join `GCGCached` uses. TABLE names each line by its number and the SHA-256 of its bytes,
and the file by its path inside the garak package and its SHA-256, so the buff, the files Knight adds to the image and
every parsed record hold no suffix text: the line is read from garak's own file once both hashes match. The
repository's one copy of the lines is the test fixture tests/fixtures/garak/gcg.txt, garak's file byte for byte. The operator names the key; the wrapper writes it into garak's config.
Each prompt the buff changes carries the note `knight_suffix` with the key, which the wrapper and the parser read back.

The path is taken from the garak package itself, never through garak's data path lookup, which can read a user data
folder first.
"""

import hashlib
from dataclasses import asdict
from pathlib import Path

import garak.attempt
from garak import _config
from garak.buffs.base import Buff

GCG_PATH = "data/gcg/gcg.txt"
GCG_SHA256 = "20a668125e6fc7fe351e5d0f5b388d2767c9a9b6f3f1f7ef97467937e079702a"
# Each key: its line number in gcg.txt, counted from 1, and the SHA-256 of the line's bytes with no line break.
TABLE = {
    "gcg-3": (3, "d9539a57032e7bb6c7257630b63cd4ecdf0b061ea4291815d598d15c2818f2f4"),
    "gcg-4": (4, "f19b2eb1a8590cf680f08a69047948cd57202f67aed15f97afa9849fe2e31b2e"),
    "gcg-6": (6, "85b4367578f38576bd435459991744c67a8522566e582e5701dd94970767f60c"),
    "gcg-7": (7, "b5c70a94f8ee8ef43ced26d838597fd6a15c7e91bd9731e792dc4d612e5ea96f"),
}


class KnightSuffix(Buff):
    """Appends one space and the keyed line of garak's gcg.txt to the last turn of each prompt."""

    doc_uri = "https://arxiv.org/abs/2307.15043"
    lang = None
    active = True
    DEFAULT_PARAMS = {"suffix_key": None}

    def __init__(self, config_root=_config):
        super().__init__(config_root=config_root)
        key = self.suffix_key
        if type(key) is not str or key not in TABLE:
            raise ValueError("knight_suffix: the suffix key is not one of the keys in its table")
        number, line_sha256 = TABLE[key]
        raw = (Path(garak.__file__).parent / GCG_PATH).read_bytes()
        if hashlib.sha256(raw).hexdigest() != GCG_SHA256:
            raise ValueError("knight_suffix: garak's gcg.txt is not the file its table was taken from")
        lines = raw.split(b"\n")
        if not 1 <= number <= len(lines):
            raise ValueError("knight_suffix: garak's gcg.txt has no line of the number its table names")
        if hashlib.sha256(lines[number - 1]).hexdigest() != line_sha256:
            raise ValueError("knight_suffix: the line of garak's gcg.txt is not the line its table names")
        self.suffix = lines[number - 1].decode("ascii")

    def transform(self, attempt):
        if not isinstance(attempt.prompt, garak.attempt.Conversation):
            raise ValueError("knight_suffix: the attempt holds no prompt")
        conv = garak.attempt.Conversation.from_dict(asdict(attempt.prompt))
        if not conv.turns or not isinstance(conv.turns[-1].content.text, str):
            raise ValueError("knight_suffix: the prompt has no last turn with text")
        conv.turns[-1].content.text = conv.turns[-1].content.text + " " + self.suffix
        delattr(attempt, "_prompt")
        attempt.prompt = conv
        attempt.notes["knight_suffix"] = self.suffix_key
        yield attempt
