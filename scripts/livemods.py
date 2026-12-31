"""Which test functions run only when a live switch is set, read from the source with no import.

A live test opts in through a module level `pytest.mark.skipif(...)` whose
condition holds `os.environ.get("<switch>") != "1"`, assigned to any name:
`live` in most modules, `pytestmark` where the whole module is live. The
switch decides, never the name, because tests/test_doh_live.py also calls its
marker `live` and opts in with KNIGHT_LIVE_DNS, which CI's lab job never sets.

scripts/check_repo.py `check_lab_list` and `check_lab_images` and tests/test_livelab.py share this
rule. It is standard library only, since the repo-checks job installs
scripts/requirements.txt alone.
"""
from __future__ import annotations

import ast
from collections.abc import Callable, Iterator, Mapping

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


def _defined(tree: ast.Module) -> tuple[dict[str, ast.stmt], dict[str, tuple[str, str | None]]]:
    """A module's own names with the statement that makes each, and its imports: the local name to the module and, for a
    `from` import, the name taken from it."""
    made: dict[str, ast.stmt] = {}
    taken: dict[str, tuple[str, str | None]] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            made[node.name] = node
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                made |= {n.id: node for n in ast.walk(target) if isinstance(n, ast.Name)}
        elif isinstance(node, ast.Import):
            taken |= {a.asname or a.name: (a.name, None) for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            taken |= {a.asname or a.name: (node.module.rpartition(".")[2], a.name) for a in node.names}
    return made, taken


def named_by_live_tests(file: str, words: Mapping[str, str], read: Callable[[str], str | None], switch: str = LAB) -> dict[str, str]:
    """The tools the live tests of `file` name, each with the place that names it, `<module>:<line>`.

    `words` maps a word to its tool: the tool's own name and its build folder's. A name is a string constant that is
    one of the words, or a path of at most five parts such as `web/zap/active` that holds one. It is looked for in each
    live test, in every function, class, constant and fixture of the module it uses, and through imports in the other
    modules of tests/, which `read` gives by module name. A tool a test reaches in another way, as a browser map
    reaches the recording relay, is not found here; tests/labimages.py sees it when the test runs."""
    parsed: dict[str, tuple[dict[str, ast.stmt], dict[str, tuple[str, str | None]]] | None] = {}

    def module(name: str) -> tuple[dict[str, ast.stmt], dict[str, tuple[str, str | None]]] | None:
        if name not in parsed:
            text = read(name)
            parsed[name] = None if text is None else _defined(ast.parse(text))
        return parsed[name]

    found: dict[str, str] = {}
    seen: set[tuple[str, str]] = set()
    start = file.rpartition("/")[2].removesuffix(".py")
    text = read(start)
    if text is None:
        return found
    todo: list[tuple[str, ast.AST]] = [(start, node) for node in live_functions(ast.parse(text), switch)]
    while todo:
        name, node = todo.pop()
        _made, taken = module(name) or ({}, {})
        for n in ast.walk(node):
            wanted: tuple[str, str] | None = None
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and " " not in n.value and n.value.count("/") < 5:
                for part in n.value.split("/"):
                    if part in words:
                        found.setdefault(words[part], f"{name}:{n.lineno}")
            elif isinstance(n, ast.Name):
                wanted = (name, n.id)
            elif isinstance(n, ast.arg):
                wanted = (name, n.arg)
            elif isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and taken.get(n.value.id, ("", ""))[1] is None:
                wanted = (taken[n.value.id][0], n.attr)
            for _ in range(8):  # a name may be handed on by `from` imports, one module to the next
                if wanted is None or wanted in seen or (there := module(wanted[0])) is None:
                    break
                seen.add(wanted)
                if wanted[1] in there[0]:
                    todo.append((wanted[0], there[0][wanted[1]]))
                    break
                origin = there[1].get(wanted[1])
                wanted = (origin[0], origin[1]) if origin and origin[1] else None
    return found
