"""What scripts/check_repo.py learns from a file's text, kept from one ask to the next, for the tests alone.

check_lab_list parses every test module, and check_test_hooks every module under tests/ and src/. The workflow guard asks
each once a run, and the checker run as a program keeps its answers only until it ends. The tests ask hundreds of times
over the whole tree, nearly every file unchanged, which took more than half of a unit shard's hour (2026-12-23). `keep`
puts a store before the three functions that work an answer out from a text alone. Its key is the whole text, the
checker's own source and the rules it reads, never a path or a time, so a changed file, another checker or a rule a test
swaps is asked again. An error is never kept. A function a test swaps in a kept checker is not in the key: such a test
takes a checker of its own, with no store.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from types import ModuleType

ASKS = ("_holds_lab_marker", "_hook_facts", "_reach_facts")
# The names in check_repo.py the three read beside the text, so a test that swaps one gets an answer of its own.
RULES = ("REPORT_HOOKS", "LOGREPORT_HOOK", "HOOK_ORDER", "SPECNAME", "COUNTER_MODULE", "COUNTER_PLUGIN", "RESULT_FIELDS",
         "PLUGIN_LOOKUP", "RUNS_A_STRING", "SETS_BY_NAME", "MARKS")
_kept: dict[tuple, object] = {}


def keep(check_repo: ModuleType) -> ModuleType:
    """`check_repo`, a loaded copy of scripts/check_repo.py, with the store before its three asks. Copies of one source
    share it."""
    if hasattr(check_repo, "kept_by_text"):
        return check_repo
    livemods = check_repo.livemods
    source = hashlib.sha256(Path(check_repo.__file__).read_bytes() + b"\0" + Path(livemods.__file__).read_bytes()).digest()

    def kept(name, ask):
        def answer(*given):
            key = (name, source, livemods.LAB, *(repr(getattr(check_repo, rule)) for rule in RULES), given)
            if key not in _kept:
                _kept[key] = ask(*given)
            return _kept[key]
        return answer

    for name in ASKS:
        setattr(check_repo, name, kept(name, getattr(check_repo, name)))
    check_repo.kept_by_text = True
    return check_repo
