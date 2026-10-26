"""Which test functions run only when a live switch is set, read from the source with no import.

A live test opts in through a module level `pytest.mark.skipif(...)` whose
condition holds `os.environ.get("<switch>") != "1"`, assigned to any name:
`live` in most modules, `pytestmark` where the whole module is live. The
switch decides, never the name, because tests/test_doh_live.py also calls its
marker `live` and opts in with KNIGHT_LIVE_DNS, which CI's lab job never sets.

scripts/check_repo.py `check_lab_list` and tests/test_livelab.py share this
rule. It is standard library only, since the repo-checks job installs
scripts/requirements.txt alone.
"""
from __future__ import annotations

import ast
from collections.abc import Iterator

LAB = "KNIGHT_LAB_TESTS"


def _off_unless_set(node: ast.AST, switch: str) -> bool:
    """Whether `node` is `os.environ.get("<switch>") != "1"`."""
    if not (isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], ast.NotEq)):
        return False
    get, one = node.left, node.comparators[0]
    return (isinstance(get, ast.Call) and ast.unparse(get.func) == "os.environ.get" and len(get.args) >= 1
            and isinstance(get.args[0], ast.Constant) and get.args[0].value == switch
            and isinstance(one, ast.Constant) and one.value == "1")


def live_markers(tree: ast.Module, switch: str = LAB) -> set[str]:
    """The module level names assigned a `pytest.mark.skipif(...)` whose condition skips unless `switch` is "1"."""
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        if not (isinstance(value, ast.Call) and ast.unparse(value.func) == "pytest.mark.skipif" and value.args):
            continue
        if any(_off_unless_set(n, switch) for n in ast.walk(value.args[0])):
            names |= {t.id for t in targets if isinstance(t, ast.Name)}
    return names


def live_functions(tree: ast.Module, switch: str = LAB) -> Iterator[ast.FunctionDef | ast.AsyncFunctionDef]:
    """Each module level test function that runs only with `switch` set: it carries one of the module's markers,
    or the module's `pytestmark` is one."""
    markers = live_markers(tree, switch)
    whole = "pytestmark" in markers
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            if whole or any(isinstance(d, ast.Name) and d.id in markers for d in node.decorator_list):
                yield node
