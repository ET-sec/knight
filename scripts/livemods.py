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
from collections.abc import Callable, Iterable, Iterator, Mapping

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
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            made[node.name] = node
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                made |= {n.id: node for n in ast.walk(target) if isinstance(n, ast.Name)}
    return made, _imports(tree.body)


def _imports(nodes: Iterable[ast.AST]) -> dict[str, tuple[str, str | None]]:
    """What the import statements among `nodes` bind, as _defined gives it."""
    taken: dict[str, tuple[str, str | None]] = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            taken |= {a.asname or a.name: (a.name, None) for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            taken |= {a.asname or a.name: (node.module.rpartition(".")[2], a.name) for a in node.names}
    return taken


def _asked_by_name(node: ast.AST) -> Iterator[str]:
    """The fixtures `node` asks for by a string: request.getfixturevalue("x") and pytest.mark.usefixtures("x")."""
    for n in ast.walk(node):
        if isinstance(n, ast.Call) and ast.unparse(n.func).rpartition(".")[2] in ("getfixturevalue", "usefixtures"):
            yield from (a.value for a in n.args if isinstance(a, ast.Constant) and isinstance(a.value, str))


def _runs_by_itself(node: ast.AST) -> bool:
    """Whether `node` is a fixture every test of its module gets with no word of it (autouse)."""
    return isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
        "fixture" in ast.unparse(d) and "autouse=True" in ast.unparse(d) for d in node.decorator_list)


def _used_by_live_tests(file: str, read: Callable[[str], str | None], switch: str) -> Iterator[tuple[str, ast.AST]]:
    """Each live test of `file`, and every function, class, constant and fixture of tests/ it uses, each with the name of
    its module: by name, by a fixture asked for as a string, and by the fixtures of the file that run by themselves, the
    imported ones too; followed through imports, at the head of a module or in a function. `read` gives a module of
    tests/ by its name."""
    parsed: dict[str, tuple[dict[str, ast.stmt], dict[str, tuple[str, str | None]]] | None] = {}

    def module(name: str) -> tuple[dict[str, ast.stmt], dict[str, tuple[str, str | None]]] | None:
        if name not in parsed:
            text = read(name)
            parsed[name] = None if text is None else _defined(ast.parse(text))
        return parsed[name]

    seen: set[tuple[str, str]] = set()
    start = file.rpartition("/")[2].removesuffix(".py")
    text = read(start)
    todo: list[tuple[str, ast.AST]] = [(start, node) for node in live_functions(ast.parse(text or ""), switch)]
    if todo and (own := module(start)) is not None:
        todo += [(start, node) for node in own[0].values() if _runs_by_itself(node)]
        todo += [(origin, there[0][word]) for origin, word in own[1].values() if word and (there := module(origin)) is not None
                 and word in there[0] and _runs_by_itself(there[0][word])]
    while todo:
        name, node = todo.pop()
        yield name, node
        taken = (module(name) or ({}, {}))[1] | _imports(ast.walk(node))
        asked = [ast.Name(word) for word in _asked_by_name(node)]
        for n in [*ast.walk(node), *asked]:
            wanted: tuple[str, str] | None = None
            if isinstance(n, ast.Name):
                wanted = (name, n.id)
            elif isinstance(n, ast.arg):
                wanted = (name, n.arg)
            elif isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and taken.get(n.value.id, ("", ""))[1] is None:
                wanted = (taken[n.value.id][0], n.attr)
            if wanted is not None and wanted[0] == name and wanted[1] in taken and taken[wanted[1]][1] is not None:
                wanted = (taken[wanted[1]][0], str(taken[wanted[1]][1]))  # taken at the head of the module or in this function
            for _ in range(8):  # a name may be handed on by `from` imports, one module to the next
                if wanted is None or wanted in seen or (there := module(wanted[0])) is None:
                    break
                seen.add(wanted)
                if wanted[1] in there[0]:
                    todo.append((wanted[0], there[0][wanted[1]]))
                    break
                origin = there[1].get(wanted[1])
                wanted = (origin[0], origin[1]) if origin and origin[1] else None


def named_by_live_tests(file: str, words: Mapping[str, str], read: Callable[[str], str | None], switch: str = LAB) -> dict[str, str]:
    """The tools the live tests of `file` name, each with the place that names it, `<module>:<line>`.

    `words` maps a word to its tool: the tool's own name and its build folder's. A name is a string constant that is
    one of the words, or a path of at most five parts such as `web/zap/active` that holds one, anywhere in what the
    tests use (_used_by_live_tests). A tool no test names is not found here: one Knight starts by itself, as it looks a
    lab name up, or one of a list a test computes (computed_by_live_tests)."""
    found: dict[str, str] = {}
    for name, node in _used_by_live_tests(file, read, switch):
        for n in ast.walk(node):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and " " not in n.value and n.value.count("/") < 5:
                for part in n.value.split("/"):
                    if part in words:
                        found.setdefault(words[part], f"{name}:{n.lineno}")
    return found


# The helper of tests/labimages.py that keeps a computed list of build folders to the ones a file's row names.
KEEPS = "labimages.may_start"


def computed_by_live_tests(file: str, read: Callable[[str], str | None], switch: str = LAB) -> dict[str, str]:
    """Each place, `<module>:<line>`, where what the live tests of `file` use readies images (`images.ensure` or
    `images.ready`) one by one over a list some call computes, with that call: no name of a tool stands there to be
    read. The list may stand in the loop, in `map`, or in a name set in the same function or at the head of the module.
    One handed through KEEPS is not one of them. A list that comes another way, as a function's argument does, is not seen."""
    found: dict[str, str] = {}
    readies = ("images.ensure", "images.ready")
    heads: dict[str, dict[str, ast.stmt]] = {}

    def calls_in(name: str, node: ast.AST, over: ast.AST, deep: int = 3) -> list[str]:
        """The calls that make `over`, through the names it is read from."""
        if name not in heads:
            heads[name] = _defined(ast.parse(read(name) or ""))[0]
        calls = [ast.unparse(c.func) for c in ast.walk(over) if isinstance(c, ast.Call)]
        for word in {n.id for n in ast.walk(over) if isinstance(n, ast.Name)} if deep else ():
            here = [n for n in ast.walk(node) if isinstance(n, (ast.Assign, ast.AnnAssign))]
            for made in [*here, heads[name].get(word)]:
                if isinstance(made, (ast.Assign, ast.AnnAssign)) and made.value is not None and any(
                        isinstance(t, ast.Name) and t.id == word for t in (made.targets if isinstance(made, ast.Assign) else [made.target])):
                    calls += calls_in(name, node, made.value, deep - 1)
        return calls

    for name, node in _used_by_live_tests(file, read, switch):
        for loop in ast.walk(node):
            if isinstance(loop, ast.Call) and ast.unparse(loop.func) == "map" and len(loop.args) > 1 and ast.unparse(loop.args[0]) in readies:
                if (calls := calls_in(name, node, loop.args[1])) and KEEPS not in calls:
                    found[f"{name}:{loop.lineno}"] = calls[0]
                continue
            if isinstance(loop, ast.For):
                rounds, body = [(loop.target, loop.iter)], list(loop.body)
            elif isinstance(loop, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                rounds, body = [(g.target, g.iter) for g in loop.generators], [loop]
            else:
                continue
            readied = {n.id for part in body for c in ast.walk(part) if isinstance(c, ast.Call) and ast.unparse(c.func) in readies
                       for a in [*c.args[:1], *(k.value for k in c.keywords if k.arg == "name")] for n in ast.walk(a) if isinstance(n, ast.Name)}
            for target, over in rounds:
                if not readied & {n.id for n in ast.walk(target) if isinstance(n, ast.Name)}:
                    continue
                if (calls := calls_in(name, node, over)) and KEEPS not in calls:
                    found[f"{name}:{loop.lineno if isinstance(loop, ast.For) else over.lineno}"] = calls[0]
    return found
