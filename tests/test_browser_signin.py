"""The signed-in browser has an image of its own, containers/browser-signin/, on scripts/check_repo.py's
TOOL_TRUST_FOLDERS: the pinned trust bundle with its build check, and no switch that ignores a certificate error in any
of its files. containers/browser/, which has one on purpose for its https targets, stays off that list and carries no credential.

What the two images share is copied, since an image takes files from its own folder alone, and the tests here hold each
copy equal to containers/browser/'s. Each failed before the folder was made: workflow.py stood in containers/browser/, whose context options
ignore certificate errors.
"""

from __future__ import annotations

import ast
import importlib.util
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SHARED, OWN = ROOT / "containers/browser", ROOT / "containers/browser-signin"
COPIES = ("browse.py", "apimap.py")
# The two names of browse.py that workflow.py has of its own: the context options, less the certificate switch, and the
# one-value argument, which writes an attribute by a built name.
NOT_COPIED = ("context_options", "Once")
# Every spelling of the switch, Playwright's in Python and in JavaScript and Chromium's own, put together here.
SWITCHES = ("ignore_" + "https_errors", "ignore" + "HTTPSErrors", "ignore-" + "certificate-errors")


def load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = before
    return module


@pytest.fixture
def workflow():
    return load(OWN / "workflow.py", "workflow_of_its_own_image")


def imports(text: str) -> set[tuple[str | None, str, str | None]]:
    """Each name a module imports at its top level: the module it is taken from, None for a plain import, the name, and
    the name it is given here."""
    return {(node.module if isinstance(node, ast.ImportFrom) else None, alias.name, alias.asname)
            for node in ast.parse(text).body if isinstance(node, (ast.Import, ast.ImportFrom)) for alias in node.names}


def statements(text: str) -> dict[str, str]:
    """Each top-level statement of a module but its docstring, which must be its first, and its imports (`imports`), by
    the names it binds, as written, with the comment lines straight above it. A statement that binds no name is kept
    under its own text."""
    lines, found = text.splitlines(), {}
    first_node, *rest = ast.parse(text).body
    assert isinstance(first_node, ast.Expr) and isinstance(first_node.value, ast.Constant) and isinstance(first_node.value.value, str), \
        "a statement stands before the docstring"
    for node in rest:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            name, first = node.name, min([node.lineno, *(d.lineno for d in node.decorator_list)])
        else:
            targets = node.targets if isinstance(node, ast.Assign) else []
            name, first = ",".join(n.id for t in targets for n in ast.walk(t) if isinstance(n, ast.Name)), node.lineno
        while lines[first - 2].startswith("#"):
            first -= 1
        body = "\n".join(lines[first - 1:node.end_lineno])
        key = name or body
        assert key not in found, f"{key} is bound twice"
        found[key] = body
    return found


def names_of(tree: ast.AST, module: str) -> set[str]:
    return {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == module}


@pytest.mark.parametrize("name", COPIES)
def test_each_statement_the_signed_in_image_copies_is_the_browsers_word_for_word(name):
    theirs, mine = statements((SHARED / name).read_text(encoding="utf-8")), statements((OWN / name).read_text(encoding="utf-8"))
    assert mine and set(mine) <= set(theirs), sorted(set(mine) - set(theirs))
    assert {key: body for key, body in mine.items() if theirs[key] != body} == {}
    # In the order they stand there, so a name one of them builds on is bound before it.
    assert list(mine) == [key for key in theirs if key in mine]
    assert not set(NOT_COPIED) & set(mine)
    # And no name is taken from another module than there: `import faketime as time` would change every copy that uses it.
    assert imports((OWN / name).read_text(encoding="utf-8")) <= imports((SHARED / name).read_text(encoding="utf-8"))


def test_the_parity_test_sees_one_changed_character_and_a_changed_comment():
    text = (OWN / "browse.py").read_text(encoding="utf-8")
    real = statements(text)
    assert statements(text.replace("MAX_REQUESTS = 512", "MAX_REQUESTS = 513", 1)) != real
    assert statements(text.replace("# The roles a click takes", "# The roles a click took", 1)) != real
    assert statements(text.replace('self.refuse("request_unrecorded")', "pass", 1)) != real
    # another module under a name the copies use, and a statement in front of the docstring.
    held = imports((SHARED / "browse.py").read_text(encoding="utf-8"))
    assert imports(text) <= held
    for new in ("import faketime as time", "import time as json", "from time import time"):
        assert not imports(text.replace("import time\n", new + "\n", 1)) <= held, new
    with pytest.raises(AssertionError, match="before the docstring"):
        statements("print()\n" + text)


def test_the_copies_hold_every_name_the_signed_in_browser_and_they_themselves_use(workflow):
    """A name missing from a copy would only show in a call that reaches it, so each one is looked up here."""
    tree = ast.parse((OWN / "workflow.py").read_text(encoding="utf-8"))
    for module, held in (("browse", workflow.browse), ("apimap", workflow.apimap)):
        assert {name for name in names_of(tree, module) if not hasattr(held, name)} == set(), module
    copied = ast.parse((OWN / "apimap.py").read_text(encoding="utf-8"))
    assert {name for name in names_of(copied, "browse") if not hasattr(workflow.browse, name)} == set()
    assert workflow.browse is workflow.apimap.browse
    assert Path(workflow.browse.__file__).parent == Path(workflow.apimap.__file__).parent == OWN


def test_the_signed_in_context_is_the_browse_context_less_the_certificate_switch_plus_the_session(workflow):
    browse = load(SHARED / "browse.py", "browse_of_the_shared_image")
    theirs, state = browse.context_options(Path("x")), {"cookies": [], "origins": []}
    assert theirs.pop(SWITCHES[0]) is True
    assert workflow.context_options(Path("x"), state) == {**theirs, "storage_state": state}


def test_no_file_of_the_signed_in_image_names_a_switch_that_ignores_certificate_errors():
    files = sorted(p for p in OWN.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    assert [p.name for p in files] == ["Dockerfile", "README.md", "apimap.py", "browse.py", "cacert.pem", "requirements.txt", "workflow.py"]
    for path in files:
        text = path.read_text(encoding="utf-8").lower()
        assert not [word for word in SWITCHES if word.lower() in text], path.name
    # The control: the shared folder does name it, so the words above are the ones to look for.
    assert SWITCHES[0] in (SHARED / "browse.py").read_text(encoding="utf-8")


def test_an_https_origin_is_refused_before_anything_starts(workflow):
    # The image reads no certificate yet, so it must open no https target (docs/engineering/known-gaps.md).
    words = ["--address", "10.20.30.40", "--host", "shop.lab.test", "--port", "443", "--scheme", "https", "--timeout", "600"]
    with pytest.raises(workflow.browse.Refused, match="--scheme"):
        workflow.job_of(words)


@pytest.mark.parametrize("again", [["--steps", "[]"], ["--steps=[]"], ["--scheme", "http"], ["--marker", "knight-lab-order", "--marker", "knight-lab-other"]])
def test_each_flag_is_taken_once_in_either_spelling(workflow, again):
    words = ["--address", "10.20.30.40", "--scheme", "http", "--steps", "[]", *again]
    with pytest.raises(workflow.browse.Refused, match=f"^{again[0].split('=')[0]} is given more than once$"):
        workflow.job_of(words)


def instructions(folder: Path) -> list[str]:
    """A Dockerfile's instructions, comments left out and continued lines joined."""
    lines = [line for line in (folder / "Dockerfile").read_text(encoding="utf-8").splitlines() if not line.startswith("#")]
    return [" ".join(line.split()) for line in "\n".join(lines).replace("\\\n", " ").splitlines() if line.strip()]


def test_the_signed_in_image_is_the_browser_image_with_the_bundle_and_its_own_script():
    pin = re.search(r'"cacert\.pem": "([0-9a-f]{64})"', (ROOT / "src" / "knight" / "trust.py").read_text(encoding="utf-8"))[1]
    check = f'chmod 0444 /opt/knight/cacert.pem && echo "{pin} /opt/knight/cacert.pem" | /usr/bin/sha256sum -c - && '
    theirs, mine = instructions(SHARED), instructions(OWN)
    assert len(theirs) == 7 and len(mine) == 8
    assert mine == [theirs[0], theirs[1], "COPY cacert.pem /opt/knight/cacert.pem", theirs[2], theirs[3].replace("RUN ", "RUN " + check, 1),
                    "COPY --chmod=0555 browse.py apimap.py workflow.py /opt/knight/", theirs[5], 'ENTRYPOINT ["/opt/knight/workflow.py"]']
    assert theirs[4] == "COPY --chmod=0555 browse.py apimap.py /opt/knight/" and not (SHARED / "workflow.py").exists()
    assert (OWN / "requirements.txt").read_bytes() == (SHARED / "requirements.txt").read_bytes()
    assert (OWN / "cacert.pem").read_bytes() == (ROOT / "config" / "authorization" / "cacert.pem").read_bytes()
