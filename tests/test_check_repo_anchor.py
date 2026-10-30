"""scripts/check_repo.py keeps the anchor's run seam in one place (step 3B/7).

`anchor.ENFORCE` and `anchor.FREE_CLASSES` decide whether `knight run` needs
the root-owned anchor. They are module constants, never an environment
variable or a file, so a process outside Knight cannot switch them off.
`check_anchor_enforce` holds the source to that: src/knight/anchor.py defines
each once, at module level, ENFORCE as True, and no module under src/knight
binds either again, whether by assignment, augmented assignment, `global`,
`setattr` or a subscript of the module's namespace. Only tests/conftest.py
turns the seam off, and tests are not checked. An edit of Knight's own code
inside the process is the code-edit residual the anchor does not close.
"""

import importlib.util
from pathlib import Path

import gitrepo

REPO = Path(__file__).resolve().parents[1]
ANCHOR = "src/knight/anchor.py"
WHY = "binds {name} outside its one definition in src/knight/anchor.py; the seam is set there and only the tests turn it off"
GOOD = '"""The anchor."""\nENFORCE = True\nFREE_CLASSES: frozenset[str] = frozenset()\n\n\ndef require(cls):\n    return ENFORCE and cls not in FREE_CLASSES\n'


def load():
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _tree(tmp_path, files, untracked=None):
    mod = load()
    mod.ROOT = tmp_path
    gitrepo.init(tmp_path)
    for name, text in {**files, **(untracked or {})}.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    gitrepo.stage(tmp_path, *files)
    errors: list[str] = []
    mod.check_anchor_enforce(errors)
    return errors


# Each test below failed before step 3B/7: check_anchor_enforce did not exist.


def test_a_module_that_binds_the_seam_is_an_error(tmp_path):
    stray = (
        "from knight import anchor\n"
        "anchor.ENFORCE = False\n"
        'setattr(anchor, "FREE_CLASSES", frozenset({"recon"}))\n'
        'vars(anchor)["ENFORCE"] = False\n'
        'anchor.FREE_CLASSES |= {"recon"}\n'
        "anchor.ENFORCE: bool = False\n"
        "del anchor.ENFORCE\n"
    )
    fine = 'from knight import anchor, estimate\nFREE_CLASSES = ("recon",)\nx = anchor.ENFORCE\n'
    errors = _tree(tmp_path, {ANCHOR: GOOD, "src/knight/stray.py": stray, "src/knight/fine.py": fine, "tests/conftest.py": stray},
                   untracked={"src/knight/loose.py": stray})
    names = ["ENFORCE", "FREE_CLASSES", "ENFORCE", "FREE_CLASSES", "ENFORCE", "ENFORCE"]
    assert errors == [f"src/knight/stray.py:{line}: {WHY.format(name=name)}" for line, name in zip(range(2, 8), names, strict=True)]


def test_the_anchor_module_binds_the_seam_once(tmp_path):
    body = GOOD + "\n\ndef off():\n    global ENFORCE\n    ENFORCE = False\n\n\nFREE_CLASSES = frozenset({'recon'})\n"
    errors = _tree(tmp_path, {ANCHOR: body})
    assert errors == [
        f"{ANCHOR}:11: {WHY.format(name='ENFORCE')}",
        f"{ANCHOR}:12: {WHY.format(name='ENFORCE')}",
        f"{ANCHOR}:15: {WHY.format(name='FREE_CLASSES')}",
    ]


def test_the_seam_is_defined_on(tmp_path):
    errors = _tree(tmp_path, {ANCHOR: GOOD.replace("ENFORCE = True", "ENFORCE = False")})
    assert errors == [f"{ANCHOR}:2: ENFORCE is defined as False; it must be True, and only the tests turn it off"]
    errors = _tree(tmp_path / "none", {ANCHOR: '"""The anchor."""\n'})
    assert errors == [f"{ANCHOR}: defines no ENFORCE at module level", f"{ANCHOR}: defines no FREE_CLASSES at module level"]


def test_the_repository_binds_the_seam_only_in_its_definition():
    mod = load()
    errors: list[str] = []
    mod.check_anchor_enforce(errors)
    assert errors == []
