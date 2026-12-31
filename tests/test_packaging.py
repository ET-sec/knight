"""The files an installed Knight carries, by scripts/release_files.py's own answer over this repository.

What the installed copy then does with them is tests/test_installed.py's. No test here holds a list of folders: the
list this module held once agreed with setup.py's, and both lacked sixteen folders the code reads."""
import argparse
import ast
import importlib.util
from pathlib import Path

import gitrepo

ROOT = Path(__file__).resolve().parents[1]


def release_files():
    spec = importlib.util.spec_from_file_location("release_files_under_test", ROOT / "scripts" / "release_files.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def bundled() -> list[str]:
    """The files of this repository an installed Knight carries."""
    return release_files().names(ROOT)


def test_every_folder_with_a_dockerfile_at_its_top_is_carried_whole():
    names, folders = set(bundled()), {path.parent.relative_to(ROOT).as_posix() for top in ("containers", "sandbox") for path in ROOT.glob(f"{top}/*/Dockerfile")}
    assert {"containers/browser", "sandbox/holder", "containers/nmap", "containers/invoke-atomic", "sandbox/egress", "sandbox/guard"} <= folders
    for folder in sorted(folders):
        assert f"{folder}/Dockerfile" in names, folder
    assert "containers/browser/browse.py" in names and "sandbox/holder/holder.sh" in names
    assert {"sandbox/wrapper/go.mod", "lab/compose.yaml", "lab/answer-key.yaml", "lab/lure/Dockerfile"} <= names


def test_what_knight_decides_from_is_carried_and_each_named_folder_holds_files():
    names, module = bundled(), release_files()
    for folder in (*module.DECIDES, *module.BUILDS):
        assert any(name.startswith(f"{folder}/") for name in names), folder
    assert {"policy/gate.rego", "catalog/tools.yaml", "config/schemas/finding.schema.json", "examples/scope/lab.yaml",
            "demo/manifest.json", "checker/knight_check.py"} <= set(names)


def _constants(tree: ast.Module) -> dict[str, str]:
    """Each module constant that names a place, by its first part: "demo", ("lab", "answer-key.yaml"), Path("lab") / "x"."""
    found = {}
    for node in tree.body:
        value = getattr(node, "value", None)
        while isinstance(value, ast.BinOp):
            value = value.left
        if isinstance(value, ast.Call) and ast.unparse(value.func) == "Path" and value.args:
            value = value.args[0]
        if isinstance(value, ast.Tuple) and value.elts:
            value = value.elts[0]
        if isinstance(node, ast.Assign | ast.AnnAssign) and isinstance(value, ast.Constant) and isinstance(value.value, str):
            found[ast.unparse(node.targets[0] if isinstance(node, ast.Assign) else node.target)] = value.value.split("/")[0]
    return found


def folders_read(text: str) -> set[str]:
    """The top names a module joins to the root it reads the repository from: `repo_root() / "policy"`, a local name
    given that root and then joined, joinpath, and a module constant in the literal's place."""
    tree, found = ast.parse(text), set()
    constants = _constants(tree)
    for scope in [tree, *(node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef))]:
        def is_root(node, known):
            return "repo_root()" in (said := ast.unparse(node)) or "_repo(" in said or (isinstance(node, ast.Name) and node.id in known)

        known = {ast.unparse(node.targets[0]) for node in ast.walk(scope) if isinstance(node, ast.Assign) and not isinstance(node.value, ast.BinOp)
                 and is_root(node.value, set()) and ("repo_root()" in ast.unparse(node.value)[-14:] or ast.unparse(node.value).startswith("_repo("))}
        for node in ast.walk(scope):
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div) and ast.unparse(node.left).startswith("layout.folder("):
                continue  # a build folder by its short name: tests/test_packed.py
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div) and not isinstance(node.left, ast.BinOp) and is_root(node.left, known):
                first = node.right
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "joinpath" and is_root(node.func.value, known):
                first = node.args[0].value if isinstance(node.args[0], ast.Starred) else node.args[0]
            else:
                continue
            if isinstance(first, ast.Constant):
                found.add(first.value.split("/")[0])
            elif isinstance(first, ast.Name) and first.id in constants:
                found.add(constants[first.id])
    return found


def test_the_finder_of_folders_the_code_reads_sees_each_way_one_is_joined():
    text = ('KEY = ("one", "x.yaml")\nPLACE = Path("two") / "y"\nNAME = "three"\n'
            "def a():\n    return gate.repo_root().joinpath(*KEY)\ndef b():\n    return repo_root() / PLACE\n"
            "def c(root=None):\n    root = root or repo_root()\n    return root / NAME / 'z'\n"
            "def d(root=None):\n    return (root or repo_root()) / 'four' / 'w'\ndef e(root):\n    repo = _repo(root)\n    return repo / 'five'\n"
            "def f(other):\n    return other / 'six'\n")
    assert folders_read(text) == {"one", "two", "three", "four", "five"}


def test_every_folder_the_code_joins_to_the_root_is_carried():
    # The folders Knight decides from are still a list by hand, and a new one with no Dockerfile would be missing
    # from an installed copy with no word said. git's own folder and the scripts are read in a clone alone.
    read: set[str] = set()
    for path in sorted((ROOT / "src" / "knight").rglob("*.py")):
        read |= folders_read(path.read_text(encoding="utf-8"))
    assert {"policy", "catalog", "profiles", "config", "checker", "lab", "demo"} <= read
    missing = read - {name.split("/")[0] for name in bundled()} - {".git", "scripts"}
    assert not missing, f"scripts/release_files.py carries none of {sorted(missing)}: add each to DECIDES"


def test_nothing_else_of_the_repository_is_carried():
    # Tests, docs, workflows and the scripts stay out: an installed copy has no use for them.
    tops = {name.split("/")[0] for name in bundled()}
    assert not tops & {"tests", "docs", "scripts", ".github", "src", "evals"}
    assert not [name for name in bundled() if "/" not in name or name.startswith("sandbox/vm/") or name == "config/facts.yaml"]


def test_the_knowledge_base_is_carried_whole_since_a_plan_of_re_2_reads_it():
    # Failed before: the folder was left out by name, so an installed Knight refused every plan under rule set re-2.
    here = {f"config/kb/{path.name}" for path in (ROOT / "config" / "kb").glob("*.yaml")}
    assert len(here) >= 5 and here <= set(bundled())


def test_the_list_of_a_source_package_is_never_tracked(tmp_path, monkeypatch, capsys):
    # A download of the tree without git would build from a tracked one, by the names of the day it was added.
    spec = importlib.util.spec_from_file_location("check_repo_release_list", ROOT / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.RELEASE_LIST == release_files().LIST
    mod.ROOT = gitrepo.init(tmp_path / "repo")
    for name in ("policy/gate.rego", "docs/RELEASE-FILES", "RELEASE-FILES"):
        (mod.ROOT / name).parent.mkdir(exist_ok=True)
        (mod.ROOT / name).write_text("x\n")
    errors: list[str] = []
    gitrepo.stage(mod.ROOT, "policy/gate.rego", "docs/RELEASE-FILES")
    mod.check_release_list(errors)
    assert errors == []
    gitrepo.stage(mod.ROOT, "RELEASE-FILES")
    mod.check_release_list(errors)
    assert len(errors) == 1 and errors[0].startswith("RELEASE-FILES: tracked at the top of the repository")
    # And the checker's own run asks it: every other check stands down, so the one error printed is this one.
    for check in [name for name in vars(mod) if name.startswith("check_") and name != "check_release_list"]:
        monkeypatch.setattr(mod, check, lambda *args, **kwargs: None)
    assert mod.run(argparse.Namespace(record_renders=False, strict_freshness=False)) == 1
    out = capsys.readouterr().out
    assert f"error: {errors[0]}" in out.splitlines() and "1 errors, 0 warnings" in out
