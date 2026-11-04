"""The SHA-256 of each module a rule set declares, the hash of the whole set, and the set's import closure.

A module's hash is over its whole source file, with CRLF read as LF, so a comment edit changes it and a checkout made
with Windows line endings does not. The file is the one the module's import spec names as its origin, and only a
Python file inside this checkout's knight package is read: a name that finds no module, a built-in, or a module from
anywhere else is a ModuleSourceError naming it. The module names come from the registry, never from a plan file.

`closure` walks each module's imports with the abstract syntax tree (AST), at module level and inside functions, and
follows every knight module it finds, so a test can hold a set's declared list to what its code reads. The parent
packages Python runs on the way in are left out: knight's own holds the version, and knight.rules is the registry,
which grows with every set. An import whose module is named only at run time cannot be followed, so the walk refuses
any reference, called or not, to a name that can make one (RUN_TIME, and `sys.modules`), and refuses an import of
any module but knight's own and the standard library modules in STDLIB, the ones web-1 reads, which import nothing a
rule could reach a knight module through.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING

from knight.rules import RuleSetError
from knight.rules.common import _hash

if TYPE_CHECKING:
    from knight.rules import RuleSet

# This checkout's knight package: the only folder a module hash reads from.
PACKAGE = Path(__file__).resolve().parents[1]
# The names through which code can import a module named only at run time, or reach one already imported. A reference
# to any of them, called or not, is refused: `compile` as a bare name only, since re.compile is a pattern.
RUN_TIME = ("__import__", "import_module", "exec", "eval", "compile", "globals", "vars", "__builtins__")
# The standard library modules a rule module may import, by full name: those web-1's modules read.
STDLIB = ("__future__", "typing", "decimal", "ipaddress", "hashlib", "json", "re", "dataclasses", "collections.abc")


class ModuleSourceError(RuleSetError):
    """A module a rule set declares, or one its rules import, has no source this checkout can read."""


def origin(name: str) -> Path:
    """The source file of module `name`, inside this checkout's knight package, or ModuleSourceError naming it."""
    try:
        spec = importlib.util.find_spec(name)
    except (ImportError, ValueError):
        spec = None
    if spec is None:
        raise ModuleSourceError(f"rule module {name} is not a module this checkout holds")
    path = Path(spec.origin).resolve() if spec.origin and spec.has_location else None
    if path is None or path.suffix != ".py" or not path.is_relative_to(PACKAGE):
        raise ModuleSourceError(f"rule module {name} is not a file of this checkout's knight package ({PACKAGE}); its hash would read something no plan can name")
    return path


def source(name: str) -> bytes:
    """The bytes of module `name`'s source, CRLF read as LF."""
    path = origin(name)
    try:
        return path.read_bytes().replace(b"\r\n", b"\n")
    except OSError as exc:
        raise ModuleSourceError(f"rule module {name} cannot be read: {exc.strerror or exc}") from exc


def module_hash(name: str) -> str:
    return hashlib.sha256(source(name)).hexdigest()


def module_hashes(rule_set: RuleSet) -> dict[str, str]:
    """Each module the set declares, by name in sorted order, to the SHA-256 of its source."""
    return {name: module_hash(name) for name in sorted(rule_set.modules)}


def rules_sha256(rule_set: RuleSet) -> str:
    """One hash for the set's modules: over the sorted name and hash pairs, so the declared order does not count."""
    return _hash([[name, digest] for name, digest in sorted(module_hashes(rule_set).items())])


def frozen_problems(rule_set: RuleSet) -> list[str]:
    """One line per module whose hash in this checkout differs from the set's frozen table, naming the module."""
    now = module_hashes(rule_set)
    problems = []
    for name in sorted({*now, *rule_set.frozen}):
        held, frozen = now.get(name), rule_set.frozen.get(name)
        if held == frozen:
            continue
        if frozen is None:
            problems.append(f"{name} is declared by {rule_set.id} and has no frozen hash")
        elif held is None:
            problems.append(f"{name} is frozen for {rule_set.id} and the set no longer declares it")
        else:
            problems.append(f"{name} is frozen at {frozen[:12]} and this checkout holds {held[:12]}; {rule_set.id} is frozen, so a change belongs in a new rule set")
    return problems


def _is_module(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def imports(name: str) -> set[str]:
    """The knight modules module `name` imports, at any depth of its code, with `from knight import x` read as knight.x."""
    path = origin(name)
    try:
        tree = ast.parse(source(name), filename=str(path))
    except (SyntaxError, ValueError) as exc:
        raise ModuleSourceError(f"rule module {name} cannot be parsed: {exc}") from exc
    package = name if path.name == "__init__.py" else name.rpartition(".")[0]
    # First every name that can import at run time, wherever it sits, so such an import is named as one.
    for node in ast.walk(tree):
        named = _run_time_name(node)
        if named is not None:
            raise ModuleSourceError(f"rule module {name} imports a module named only at run time or names {named}, which can (line {getattr(node, 'lineno', '?')}), so its closure cannot be read")
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                parts = package.split(".")
                base = ".".join(parts[: len(parts) - node.level + 1])
                module = f"{base}.{module}" if module else base
            # A submodule counts as the module it names; any other name counts as the module it comes from.
            modules = [f"{module}.{alias.name}" if _is_module(f"{module}.{alias.name}") else module for alias in node.names]
        else:
            continue
        for module in modules:
            if module not in STDLIB and module != "knight" and not module.startswith("knight."):
                raise ModuleSourceError(f"rule module {name} imports {module} (line {node.lineno}), which is neither a knight module nor a standard library module a rule may import ({', '.join(STDLIB)}), so its closure cannot be read")
        found.update(modules)
    return {m for m in found if m == "knight" or m.startswith("knight.")}


def _run_time_name(node: ast.AST) -> str | None:
    """The name in RUN_TIME, or `sys.modules`, this node refers to, as a name, an attribute or an imported name."""
    if isinstance(node, ast.Name) and node.id in RUN_TIME:
        return node.id
    if isinstance(node, ast.Attribute):
        if node.attr in RUN_TIME and node.attr != "compile":
            return node.attr
        if node.attr == "modules" and isinstance(node.value, ast.Name) and node.value.id == "sys":
            return "sys.modules"
    if isinstance(node, ast.alias) and node.name.rpartition(".")[2] in RUN_TIME:
        return node.name
    return None


def closure(modules: Iterable[str]) -> set[str]:
    """The modules given and every knight module they import, followed to the end."""
    seen: set[str] = set()
    todo = list(modules)
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        todo.extend(imports(name) - seen)
    return seen
