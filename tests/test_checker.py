"""The stand-alone bundle checker, checker/knight_check.py (decision 0047).

The checker is one file a client runs with a plain Python. These tests hold it to two fixed points: it imports nothing
from Knight and nothing outside the standard library, and it opens no socket and starts no program. Every run here is
its own process under -I and -S (tests/bundlefix.py `run_checker`), over a bundle built by hand, so a Knight on the
path can never be what makes a check pass.
"""
from __future__ import annotations

import ast
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import bundlefix
from bundlefix import CHECKER, build, lines, plain_python, run_checker, sha256
from test_findings import ENGAGEMENT as KNIGHT_ENGAGEMENT
from test_findings import csp_at_root, scan, three, three_verdict
from test_packaging import bundled
from test_report import NOTES, keys, signed  # noqa: F401
from test_run import home  # noqa: F401

HELD = "every check this tool can make held"
# What the checker can never check, word for word (decision 0047 item 10). A change here is a change to what a reader is told.
CANNOT_CHECK = [
    "- the copy of this tool in the bundle: only the manifest the operator made covers it, so a reader who does not take the operator's word gets the checker "
    "from the Knight project and not from the bundle",
    "- whether the operator's key is the operator's: only the fingerprint in the engagement letter says so",
    "- whether the witness key is the client's: only its fingerprint, compared with the client's own key, says so",
    "- anything before the witness: the witness bounds a rewrite of the chain only from the moment the client signed, and with no witness nothing bounds it",
    "- passkeys and approvals: no passkey assertion is verified, so who approved a call or a signature cannot be checked from it",
    "- the scope's co-signature: when the bundle holds scope/scope.yaml.cosig this tool holds that file to its SHA-256 and verifies no signature in it, so "
    "nothing here shows the client's signature on the scope",
    "- evidence: the bundle holds no opened evidence, so no SHA-256 the report names for a record or an evidence file can be checked",
    "- the report's findings text: only the report's header and its evidence index are held to the chain, so what the report says of a finding is the "
    "operator's signed word and no more",
    "- a submission refused before its scope verified, which leaves no record",
    "- whether a replay's verdict is right: judging it again needs the sealed records",
    "- the tester's notes and the scope's YAML text beyond their hashes: a person reads those",
]
# The standard library modules the checker may import, each for one job: reading files, hashing, JSON, patterns, base64.
ALLOWED_IMPORTS = {"base64", "hashlib", "json", "os", "re", "stat", "sys"}
# Everything of `os` and `sys` the checker may touch. None of them writes a file, opens a socket or starts a program.
ALLOWED_OS = {"open", "read", "close", "fstat", "lstat", "scandir", "path", "O_RDONLY", "O_NOFOLLOW", "O_NONBLOCK", "O_BINARY", "O_DIRECTORY",
              "supports_dir_fd", "stat"}
ALLOWED_SYS = {"argv", "stdout", "stderr", "exit", "path", "flags"}
FORBIDDEN_NAMES = {"eval", "exec", "compile", "__import__", "open", "input", "breakpoint", "globals", "locals", "vars", "getattr", "setattr", "delattr",
                   "__builtins__", "importlib", "print"}
# Every way the checker reaches into a module it imports, written out whole. A name reached through another, such as
# os.path.os.system or json.codecs.open, is a chain that is not here: every module holds the modules it imports itself,
# so any of them is a way to all of Python unless each chain is held to this list.
ALLOWED_CHAINS = {
    "os.open", "os.read", "os.close", "os.fstat", "os.lstat", "os.scandir", "os.path.join", "os.path.isdir",
    "os.O_RDONLY", "os.O_NOFOLLOW", "os.O_NONBLOCK", "os.O_BINARY", "os.O_DIRECTORY", "os.supports_dir_fd", "os.stat",
    "sys.argv", "sys.exit", "sys.path", "sys.flags.isolated", "sys.flags.safe_path", "sys.stdout", "sys.stderr",
    "base64.b64decode", "base64.b64encode", "hashlib.sha256", "hashlib.sha512", "hashlib.shake_128", "hashlib.shake_256", "json.dumps", "json.loads", "re.compile",
    "stat.S_ISDIR", "stat.S_ISLNK", "stat.S_ISREG", "stat.FILE_ATTRIBUTE_REPARSE_POINT",
}
# A name that opens with two underscores leads from any value to its class, to every class and to what Python was built
# with. The checker reads three: its own name and file, and the name of the type of an error it did not expect, each
# of which is text and nothing more.
ALLOWED_UNDERSCORE_NAMES = {"__name__", "__file__"}
ALLOWED_UNDERSCORE_ATTRIBUTES = {"__name__"}


def _chain(node: ast.AST) -> str | None:
    """`a.b.c` for an attribute chain that starts at a plain name, or None for any other expression."""
    names = []
    while isinstance(node, ast.Attribute):
        names.append(node.attr)
        node = node.value
    return ".".join([node.id, *reversed(names)]) if isinstance(node, ast.Name) else None


def tree() -> ast.Module:
    return ast.parse(CHECKER.read_text(encoding="utf-8"))


def not_held(n: int) -> str:
    return f"{n} checks did not hold"


def verdict(proc) -> str:
    return lines(proc)[-1]


def failures(proc) -> list[str]:
    return [line for line in lines(proc) if line.startswith("not held: ")]


# --- the two fixed points -----------------------------------------------------------------------------------------


def test_the_checker_imports_only_the_standard_library():
    imported = set()
    for node in ast.walk(tree()):
        if isinstance(node, ast.Import):
            imported |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "a relative import reaches for a file beside the checker"
            imported.add((node.module or "").split(".")[0])
    assert imported <= ALLOWED_IMPORTS, sorted(imported - ALLOWED_IMPORTS)
    assert ALLOWED_IMPORTS <= set(sys.stdlib_module_names)
    assert "knight" not in imported


def breaks(source: str) -> list[str]:
    """Every place where `source` could reach past the two fixed points, as its text alone shows it: an empty list for
    the checker as it is. The rules are written over the text of any Python file, so a test can hold them to a copy of
    the checker with one more line in it and show that the line is seen."""
    module = ast.parse(source)
    found: list[str] = []
    inner = {id(node.value) for node in ast.walk(module) if isinstance(node, ast.Attribute)}
    roots = set()
    for node in ast.walk(module):
        if isinstance(node, ast.Attribute) and id(node) not in inner:
            chain = _chain(node)
            if chain is not None and chain.split(".")[0] in ALLOWED_IMPORTS:
                if chain not in ALLOWED_CHAINS:
                    found.append(f"line {node.lineno} reaches {chain}")
                root = node
                while isinstance(root, ast.Attribute):
                    root = root.value
                roots.add(id(root))
        # No import gives a module or one of its functions another name, and nothing is imported from inside a module.
        if isinstance(node, ast.ImportFrom):
            found.append(f"line {node.lineno} imports from inside a module")
        if isinstance(node, ast.Import):
            if not all(alias.asname is None and "." not in alias.name for alias in node.names):
                found.append(f"line {node.lineno} renames an import")
            found += [f"line {node.lineno} imports {alias.name}" for alias in node.names if alias.name.split(".")[0] not in ALLOWED_IMPORTS]
    used_os, used_sys = set(), set()
    for node in ast.walk(module):
        # A module appears only at the start of such a chain: none is passed, stored or handed to another name.
        if isinstance(node, ast.Name) and node.id in ALLOWED_IMPORTS and id(node) not in roots:
            found.append(f"line {node.lineno} uses {node.id} on its own")
        if isinstance(node, ast.Name) and node.id.startswith("__") and node.id not in ALLOWED_UNDERSCORE_NAMES:
            found.append(f"line {node.lineno} names {node.id}")
        if isinstance(node, ast.Attribute) and node.attr.startswith("__") and node.attr not in ALLOWED_UNDERSCORE_ATTRIBUTES:
            found.append(f"line {node.lineno} reads {node.attr} of a value")
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in ("os", "sys"):
            (used_os if node.value.id == "os" else used_sys).add(node.attr)
        if isinstance(node, ast.Name) and node.id in FORBIDDEN_NAMES:
            found.append(f"line {node.lineno} names {node.id}")
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and "://" in node.value:
            found.append(f"line {node.lineno} holds a URL")
    found += [f"the file reaches os.{name}" for name in sorted(used_os - ALLOWED_OS)] + [f"the file reaches sys.{name}" for name in sorted(used_sys - ALLOWED_SYS)]
    # Nothing but `say` so much as names a stream's write, wherever it sits in the file, called or not.
    inside = {id(n) for say in ast.walk(module) if isinstance(say, ast.FunctionDef) and say.name == "say" for n in ast.walk(say)}
    for node in ast.walk(module):
        if isinstance(node, ast.Attribute) and node.attr in ("write", "writelines", "buffer", "stdout", "stderr", "__stdout__", "__stderr__") and id(node) not in inside:
            found.append(f"line {node.lineno} names {node.attr} outside say")
    # One function writes to the terminal. (`print` is among the names no line holds, in a function or outside one.)
    for func in [n for n in ast.walk(module) if isinstance(n, ast.FunctionDef) and n.name != "say"]:
        for node in ast.walk(func):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("write", "writelines", "print")
                    or isinstance(node, ast.Name) and node.id == "print"):
                found.append(f"line {node.lineno}: {func.name} writes to the terminal")
    return found


def test_the_checker_reaches_the_modules_it_imports_only_by_the_chains_listed_and_gives_none_another_name():
    assert breaks(CHECKER.read_text(encoding="utf-8")) == []


# A line that reaches past a fixed point, each put into a copy of the checker. The first group are ways the review
# before this one closed. The second are other ways, which start
# at no `os` and no `sys`, and a few of their kind.
WAYS_AROUND = [
    "import socket",
    "from os import system",
    "import os as o",
    "import os.path",
    "def f():\n    os.path.os.system('x')",
    "def f():\n    os.system('x')",
    "def f():\n    g = os\n    return g",
    "def f():\n    w = sys.stdout.write\n    return w",
    "def f():\n    eval('1')",
    "def f():\n    return 'http' + '://example.test'[0:] + 'x://y'",
    "def f():\n    print('held')",
    "def f(x):\n    x.write('held')",
    "def f():\n    json.codecs.builtins.__import__('socket')",
    "def f():\n    json.codecs.open('x', 'w')",
    "def f():\n    return re.enum.sys.modules",
    "def f():\n    return hashlib.__builtins__['open']",
    "def f():\n    return ().__class__.__base__.__subclasses__()",
    "print('every check this tool can make held')",
    "def f():\n    j = json\n    return j",
    "def f():\n    return base64.binascii",
    "def f():\n    return stat.os",
    "def f(x):\n    return x.__dict__",
    "def f():\n    return __loader__",
    "def f():\n    return __spec__.loader",
    "def f():\n    return json.loads.__globals__",
]
# Lines of the checker's own kind, which the rules leave alone.
NO_WAY_AROUND = ["def f(x):\n    return type(x).__name__", "def f():\n    return json.loads('1'), hashlib.sha256(b'').hexdigest(), re.compile('x').pattern",
                 "def f():\n    return __name__, __file__"]


@pytest.mark.parametrize("line", WAYS_AROUND)
def test_each_way_around_the_fixed_points_is_one_the_static_rules_see(line):
    source = CHECKER.read_text(encoding="utf-8")
    assert breaks(source + "\n\n" + line + "\n") != [], line


def test_the_static_rules_leave_the_checkers_own_kind_of_line_alone():
    source = CHECKER.read_text(encoding="utf-8")
    for line in NO_WAY_AROUND:
        assert breaks(source + "\n\n" + line + "\n") == [], line


def test_the_checker_names_no_socket_no_url_and_starts_no_program(tmp_path):
    # In its text: no name that evaluates text or reaches a module by a string, no URL, and nothing of `os` or `sys`
    # outside the lists above.
    assert breaks(CHECKER.read_text(encoding="utf-8")) == []
    # The same from the outside: an audit hook records what a whole run does, over a bundle that passes and one that
    # does not. No socket, no child, and no file opened for anything but reading.
    good, bad = build(tmp_path / "good").root, build(tmp_path / "bad")
    (bad.root / "notes.yaml").write_bytes(b"changed\n")
    witnessed, other_type, broken = build(tmp_path / "witnessed"), build(tmp_path / "other-type"), build(tmp_path / "broken")
    bundlefix.add_witness(witnessed)
    _other_type_witness(other_type, _other_type_line("ecdsa"), b"ecdsa-sha2-nistp256")
    (broken.root / "manifest.json").write_bytes(b"{")
    probe = (
        "import os, runpy, sys\n"
        "seen = []\n"
        "def hook(event, args):\n"
        "    if event.split('.')[0] in ('socket', 'subprocess', 'ctypes', 'urllib', 'http', 'ftplib', 'smtplib') or event in (\n"
        "            'os.system', 'os.exec', 'os.fork', 'os.forkpty', 'os.posix_spawn', 'os.spawn', 'os.startfile', 'os.kill',\n"
        "            'os.remove', 'os.rename', 'os.mkdir', 'os.rmdir', 'os.truncate', 'os.chmod', 'os.chown', 'os.symlink', 'os.link'):\n"
        "        seen.append(event)\n"
        "    if event == 'open' and isinstance(args[2], int) and args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC):\n"
        "        seen.append('open for writing: %r' % (args[0],))\n"
        "sys.addaudithook(hook)\n"
        "checker = sys.argv[1]\n"
        "sys.argv = [checker, *sys.argv[2:]]\n"
        "code = None\n"
        "try:\n"
        "    runpy.run_path(checker, run_name='__main__')\n"
        "except SystemExit as stop:\n"
        "    code = stop.code\n"
        "sys.stderr.write('AUDIT %r %r\\n' % (code, seen))\n"
    )
    # Every way a run can end: a pass, a failed check, a witness that held, a witness of a key type the tool does not
    # verify (a failure with the flag and without it), a manifest it cannot read, and no folder at all.
    runs = [([str(good)], 0), ([str(bad.root)], 1), ([str(witnessed.root)], 0), (["--require-witness", str(witnessed.root)], 0), ([str(other_type.root)], 1),
            (["--require-witness", str(other_type.root)], 1), ([str(broken.root)], 2), ([str(tmp_path / "missing")], 2), ([], 2)]
    for argv, code in runs:
        proc = plain_python(["-c", probe, str(CHECKER), *argv], cwd=tmp_path)
        assert proc.stderr.decode().splitlines()[-1] == f"AUDIT {code} []", (argv, proc.stderr)


def test_the_checker_runs_as_its_own_process_with_no_knight_on_its_path(tmp_path):
    # The child the checker runs in can import neither Knight nor the cryptography library, so nothing but the checker's
    # own code and the standard library is what passes this bundle.
    for name in ("knight", "cryptography", "yaml"):
        probe = plain_python(["-c", f"import {name}"], cwd=tmp_path)
        assert probe.returncode == 1 and b"ModuleNotFoundError" in probe.stderr, name
    # A copy of the checker alone in a folder, as a client holds it: nothing beside it to import.
    alone = tmp_path / "alone"
    alone.mkdir()
    (alone / "knight_check.py").write_bytes(CHECKER.read_bytes())
    bundle = build(tmp_path / "bundle")
    proc = run_checker(bundle.root, checker=alone / "knight_check.py")
    assert proc.returncode == 0, proc.stdout
    assert verdict(proc) == HELD and proc.stderr == b""
    assert sorted(p.name for p in alone.iterdir()) == ["knight_check.py"], "the checker wrote beside itself"


# Every module the checker imports, and the ones Python itself imports for them at that moment, planted as a file.
PLANTED = ("__future__", "base64", "binascii", "hashlib", "json", "os", "posixpath", "re", "stat", "struct", "sys", "types")


def test_a_file_planted_beside_the_checker_is_never_imported(tmp_path):
    # Python puts the folder of the script it runs first on its import path. The bundle's own copy of the checker
    # sits in a folder someone else made, so a file there named like a standard module would run in the checker's
    # place, before its first check, and could print a pass. Each planted file below says so and stops with status 0.
    for no_site in (False, True):
        bundle = build(tmp_path / f"bundle-{no_site}")
        for name in PLANTED:
            (bundle.root / f"{name}.py").write_text(f"print('PLANTED {name}')\nraise SystemExit(0)\n")
        unlisted = [f"not held: {name}.py is in the bundle and the manifest does not list it" for name in sorted(PLANTED)]
        for argv, cwd in ((["knight_check.py", "."], bundle.root), ([str(bundle.root / "knight_check.py"), str(bundle.root)], tmp_path)):
            proc = bundlefix.bare_python(argv, cwd, no_site)
            assert b"PLANTED" not in proc.stdout + proc.stderr, (no_site, argv, proc.stdout[:200])
            assert proc.returncode == 1 and proc.stderr == b""
            # The checker ran, and what it found is the planted files, each named as a file the manifest does not list.
            assert failures(proc) == unlisted
            assert verdict(proc) == not_held(len(PLANTED))


def test_the_checker_takes_its_own_folder_off_the_import_path_before_it_imports_anything_else():
    body = tree().body
    assert isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant), "the file opens with its docstring"
    # The one import before the path is cleaned is `sys`, which Python always has loaded. There is no `from __future__`
    # line: that is an import too, and it would have to come first.
    assert isinstance(body[1], ast.Import) and [alias.name for alias in body[1].names] == ["sys"]
    guard = body[2]
    assert isinstance(guard, ast.If) and any(isinstance(n, ast.Delete) for n in ast.walk(guard)), "the path is cleaned right after"
    assert not any(isinstance(n, (ast.Import, ast.ImportFrom)) for n in ast.walk(guard))
    later = [n for n in body[3:] if isinstance(n, (ast.Import, ast.ImportFrom))]
    assert sorted(alias.name for n in later for alias in n.names) == sorted(ALLOWED_IMPORTS - {"sys"})
    assert all(isinstance(n, ast.Import) for n in ast.walk(tree()) if isinstance(n, (ast.Import, ast.ImportFrom)))
    # With no `from __future__ import annotations`, Python 3.8 evaluates every annotation of a function as it is
    # defined. Each one is a plain name or text, so none needs a later Python.
    for node in ast.walk(tree()):
        notes = []
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = node.args
            notes = [a.annotation for a in [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg] if a is not None] + [node.returns]
        elif isinstance(node, ast.AnnAssign):
            notes = [node.annotation]
        for note in notes:
            assert note is None or isinstance(note, (ast.Name, ast.Constant)), f"line {note.lineno}: an annotation Python 3.8 cannot evaluate"


def test_the_checker_parses_as_the_oldest_python_a_client_is_likely_to_hold():
    # A client's machine may hold an older Python than Knight needs; the checker's syntax is held to Python 3.8.
    ast.parse(CHECKER.read_text(encoding="utf-8"), feature_version=(3, 8))


def test_only_one_function_of_the_checker_writes_to_the_terminal():
    writers = []
    for func in [n for n in ast.walk(tree()) if isinstance(n, ast.FunctionDef)]:
        for node in ast.walk(func):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("write", "writelines", "print"):
                writers.append(func.name)
            if isinstance(node, ast.Name) and node.id == "print":
                writers.append(func.name)
    assert writers == ["say"], writers


# --- the files and the manifest -----------------------------------------------------------------------------------


def test_a_bundle_built_to_the_decision_passes_and_ends_with_the_fixed_sentence(tmp_path):
    bundle = build(tmp_path / "bundle")
    proc = run_checker(bundle.root)
    assert proc.returncode == 0, proc.stdout
    assert verdict(proc) == HELD and failures(proc) == []
    assert f"engagement: {bundlefix.ENGAGEMENT}" in lines(proc)
    assert f"held: all {len(bundle.files)} files the manifest lists have the SHA-256 it names, and the bundle holds no other file" in lines(proc)


def test_a_listed_file_with_another_hash_fails_and_is_named(tmp_path):
    bundle = build(tmp_path / "bundle")
    (bundle.root / "notes.yaml").write_bytes(b"tester:\n  name: Someone Else\n")
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: notes.yaml has another SHA-256 than the manifest names"]
    assert verdict(proc) == not_held(1)


def test_a_listed_file_that_is_missing_fails_and_is_named(tmp_path):
    bundle = build(tmp_path / "bundle")
    (bundle.root / "README.txt").unlink()
    (bundle.root / bundle.report).unlink()
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: README.txt is not in the bundle", f"not held: {bundle.report} is not in the bundle"]
    assert verdict(proc) == not_held(2)


def test_a_file_the_manifest_does_not_list_fails_unless_it_is_a_witness_file(tmp_path):
    bundle = build(tmp_path / "bundle")
    bundlefix.add_witness(bundle)
    assert run_checker(bundle.root).returncode == 0
    # Anywhere else an unlisted file fails, and so does a file under witness/ that is no witness file.
    (bundle.root / "extra.txt").write_bytes(b"x")
    (bundle.root / "chain" / "other.jsonl").write_bytes(b"x")
    (bundle.root / "witness" / "notes.txt").write_bytes(b"x")
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == [
        "not held: chain/other.jsonl is in the bundle and the manifest does not list it",
        "not held: extra.txt is in the bundle and the manifest does not list it",
        "not held: witness/notes.txt is in the bundle and the manifest does not list it",
    ]


def test_a_manifest_that_lists_a_witness_file_or_a_path_outside_the_format_cannot_be_read(tmp_path):
    for path in ("witness/client.pub", "witness/manifest.json.sig", "extra.txt", "chain/other.jsonl", "manifest.json", "manifest.sig.json"):
        bundle = build(tmp_path / path.replace("/", "-"))
        bundle.manifest["files"][path] = sha256(b"x")
        bundle.write_manifest()
        proc = run_checker(bundle.root)
        assert proc.returncode == 2, path
        assert failures(proc) == [f"not held: manifest.json lists {path}, which the bundle format does not hold"]


def test_a_manifest_that_leaves_out_a_file_the_format_needs_cannot_be_read(tmp_path):
    bundle = build(tmp_path / "bundle")
    del bundle.manifest["files"]["public/operator.pub.pem"]
    bundle.write_manifest()
    proc = run_checker(bundle.root)
    assert proc.returncode == 2
    assert failures(proc) == ["not held: manifest.json does not list public/operator.pub.pem, which every bundle holds"]


@pytest.mark.parametrize("climbing", ["../outside.txt", "chain/../../outside.txt", "/etc/hostname", "chain\\..\\outside.txt", "chain//x.jsonl",
                                      "./notes.yaml", "notes.yaml/", "", "chain/a/b.jsonl"])
def test_a_path_that_climbs_out_is_refused_and_never_read(tmp_path, climbing):
    bundle = build(tmp_path / "bundle")
    (tmp_path / "outside.txt").write_bytes(b"outside the bundle")
    bundle.manifest["files"][climbing] = sha256(b"outside the bundle")
    bundle.write_manifest()
    proc = run_checker(bundle.root)
    assert proc.returncode == 2
    assert len(failures(proc)) == 1 and failures(proc)[0].endswith("which the bundle format does not hold")
    assert verdict(proc) == not_held(1)


def test_a_symbolic_link_or_a_path_that_climbs_out_is_refused_and_never_read(tmp_path):
    # A link at a listed path, to a file outside with the very bytes the manifest names: a checker that followed it
    # would find the right hash and pass.
    bundle = build(tmp_path / "file-link")
    outside = tmp_path / "outside-notes.yaml"
    outside.write_bytes(bundle.files["notes.yaml"])
    (bundle.root / "notes.yaml").unlink()
    (bundle.root / "notes.yaml").symlink_to(outside)
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: notes.yaml is a link, and this tool follows none"]
    # A link in place of a folder, to a folder outside that holds the right chain.
    bundle = build(tmp_path / "folder-link")
    away = tmp_path / "away"
    (bundle.root / "chain").rename(away)
    (bundle.root / "chain").symlink_to(away, target_is_directory=True)
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: chain is a link, and this tool follows none",
                              f"not held: {bundle.chain_path} is not in the bundle"]
    # A link the manifest does not list, a folder the format does not hold, and a pipe that would block a reader for ever.
    bundle = build(tmp_path / "strays")
    (bundle.root / "stray").symlink_to("/etc/passwd")
    (bundle.root / "deep").mkdir()
    (bundle.root / "deep" / "file").write_bytes(b"x")
    (bundle.root / "chain" / "nested").mkdir()
    os.mkfifo(bundle.root / "pipe")
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == [
        "not held: chain/nested is a folder the bundle format does not hold, and this tool did not open it",
        "not held: deep is a folder the bundle format does not hold, and this tool did not open it",
        "not held: pipe is not a regular file, and this tool did not read it",
        "not held: stray is a link, and this tool follows none",
    ]


def test_a_link_at_the_manifest_itself_is_refused_before_anything_is_read(tmp_path):
    # The manifest is the one file read before the folder is walked, so only the reader's own look can refuse it.
    bundle = build(tmp_path / "bundle")
    outside = tmp_path / "outside-manifest.json"
    (bundle.root / "manifest.json").rename(outside)
    (bundle.root / "manifest.json").symlink_to(outside)
    proc = run_checker(bundle.root)
    assert proc.returncode == 2
    assert failures(proc) == ["not held: manifest.json is a link, and this tool follows none"]
    assert lines(proc)[0] == failures(proc)[0], "nothing of the linked file was read or printed"
    # The same for the signature file beside it, which the manifest does not list either.
    bundle = build(tmp_path / "sig")
    outside = tmp_path / "outside-manifest.sig.json"
    (bundle.root / "manifest.sig.json").rename(outside)
    (bundle.root / "manifest.sig.json").symlink_to(outside)
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert set(failures(proc)) == {"not held: manifest.sig.json is a link, and this tool follows none"}
    assert not any("signed a statement over this manifest" in line for line in lines(proc))


def test_a_bundle_with_the_two_optional_scope_files_passes_and_each_must_be_listed(tmp_path):
    # A scope signed with a passkey has a .passkey.json beside it, and a co-signed one a .cosig (decision 0047, item 2).
    bundle = build(tmp_path / "bundle")
    bundle.files["scope/scope.yaml.passkey.json"] = b'{"kind": "webauthn"}\n'
    bundle.files["scope/scope.yaml.cosig"] = b"-----BEGIN SSH SIGNATURE-----\n"
    bundle.relist()
    bundle.write()
    proc = run_checker(bundle.root)
    assert proc.returncode == 0, proc.stdout
    assert f"held: all {len(bundle.files)} files the manifest lists have the SHA-256 it names, and the bundle holds no other file" in lines(proc)
    # On disk and not in the manifest, each is one more file the manifest does not list.
    bundle = build(tmp_path / "unlisted")
    (bundle.root / "scope" / "scope.yaml.cosig").write_bytes(b"x")
    proc = run_checker(bundle.root)
    assert failures(proc) == ["not held: scope/scope.yaml.cosig is in the bundle and the manifest does not list it"]


def test_a_pipe_at_a_listed_path_is_never_opened(tmp_path):
    bundle = build(tmp_path / "bundle")
    (bundle.root / "notes.yaml").unlink()
    os.mkfifo(bundle.root / "notes.yaml")
    proc = run_checker(bundle.root)  # a checker that opened the pipe would wait for a writer until the time limit
    assert proc.returncode == 1
    assert failures(proc) == ["not held: notes.yaml is not a regular file, and this tool did not read it"]


def test_a_file_larger_than_the_cap_is_refused_and_a_folder_with_too_many_files_cannot_be_read(tmp_path):
    checker = bundlefix.load_checker()
    bundle = build(tmp_path / "big")
    with open(bundle.root / "notes.yaml", "wb") as fh:
        fh.truncate(checker.MAX_FILE + 1)  # a sparse file: its size is over the cap and it takes no room on disk
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == [f"not held: notes.yaml is larger than the {checker.MAX_FILE} bytes this tool reads of one file"]
    bundle = build(tmp_path / "many")
    for n in range(checker.MAX_FILES + 1):
        (bundle.root / f"extra-{n}").write_bytes(b"")
    proc = run_checker(bundle.root)
    assert proc.returncode == 2
    assert failures(proc) == [f"not held: the folder holds more than the {checker.MAX_FILES} files and folders this tool reads"]


def test_text_from_the_bundle_cannot_write_a_control_character_to_the_terminal(tmp_path):
    hostile = "\x1b[2J\x1b]0;owned\x07\r\nheld: all is well\x7f‮\x00"
    outputs = []
    # A file name: Linux lets a name hold any byte but the slash and the zero byte.
    bundle = build(tmp_path / "name")
    (bundle.root / "extra\x1b[2J\x1b]0;owned\x07\r\nheld: all is well\x7f‮").write_bytes(b"x")
    try:
        (bundle.root / os.fsdecode(b"not-utf8-\xff\xfe")).write_bytes(b"x")
    except OSError:
        pass  # a file system that takes only UTF-8 names, such as the Mac's, holds no such file to be shown
    outputs.append(run_checker(bundle.root))
    # The manifest's own values, each echoed by some refusal.
    for key in ("schema", "engagement", "operator_key", "report"):
        bundle = build(tmp_path / key)
        bundle.manifest[key] = hostile
        bundle.write_manifest()
        outputs.append(run_checker(bundle.root))
    bundle = build(tmp_path / "path")
    bundle.manifest["files"][hostile] = sha256(b"x")
    bundle.write_manifest()
    outputs.append(run_checker(bundle.root))
    bundle = build(tmp_path / "key")
    bundle.manifest[hostile] = hostile
    bundle.write_manifest()
    outputs.append(run_checker(bundle.root))
    # The folder's own name, which the person typed, is cleaned too.
    outputs.append(run_checker(tmp_path / "no-such-\x1b[2J-folder"))
    for proc in outputs:
        assert proc.returncode in (1, 2)
        shown = proc.stdout + proc.stderr
        assert all(byte == 0x0A or 0x20 <= byte < 0x7F for byte in shown), shown
        # The newline in the hostile text opens no line of its own: no line says a check held that the checker did not make.
        assert "held: all is well" not in lines(proc)
        assert verdict(proc).endswith("checks did not hold")
    assert "\\x1b[2J" in outputs[0].stdout.decode() and "\\u202e" in outputs[0].stdout.decode()
    # A value is shown only up to a fixed length, so a huge one cannot push the verdict off the screen.
    bundle = build(tmp_path / "long")
    bundle.manifest["engagement"] = "e" * 100_000
    bundle.write_manifest()
    proc = run_checker(bundle.root)
    assert proc.returncode == 2 and max(len(line) for line in lines(proc)) < 600


# --- what it always says ------------------------------------------------------------------------------------------


def test_the_checker_always_prints_what_it_cannot_check_whatever_else_it_finds(tmp_path):
    good = build(tmp_path / "good")
    damaged = build(tmp_path / "damaged")
    (damaged.root / "notes.yaml").write_bytes(b"changed\n")
    no_manifest = build(tmp_path / "no-manifest")
    (no_manifest.root / "manifest.json").unlink()
    not_json = build(tmp_path / "not-json")
    (not_json.root / "manifest.json").write_bytes(b"{not json")
    a_file = tmp_path / "a-file"
    a_file.write_bytes(b"x")
    runs = [(good.root, 0), (damaged.root, 1), (no_manifest.root, 2), (not_json.root, 2), (tmp_path / "missing", 2), (a_file, 2)]
    for folder, code in runs:
        proc = run_checker(folder)
        assert proc.returncode == code, (folder, proc.stdout)
        out = lines(proc)
        # The limits come last before the verdict, in the decision's order, on every run.
        assert out[-len(CANNOT_CHECK) - 2:-1] == ["This tool cannot check:", *CANNOT_CHECK], folder
        assert out[-1] == (HELD if code == 0 else not_held(1))
    assert bundlefix.load_checker().CANNOT_CHECK == tuple(line[2:] for line in CANNOT_CHECK)


@pytest.mark.parametrize("argv", [[], ["one", "two"], ["--no-such-flag", "folder"], ["--require-witness"], ["--require-witness", "one", "two"]])
def test_a_run_that_names_no_one_folder_prints_how_to_run_it_and_exits_2(tmp_path, argv):
    proc = plain_python([str(CHECKER), *argv], cwd=tmp_path)
    assert proc.returncode == 2 and proc.stdout == b""
    assert proc.stderr.decode().splitlines()[0] == "usage: python3 -I knight_check.py [--require-witness] DIR"


# --- the manifest's shape -----------------------------------------------------------------------------------------


def _with(bundle: bundlefix.Bundle, **changes) -> None:
    for key, value in changes.items():
        if value is None:
            del bundle.manifest[key]
        else:
            bundle.manifest[key] = value
    bundle.write_manifest()


@pytest.mark.parametrize("changes, said", [
    ({"schema": "knight.bundle/2"}, "manifest.json names the bundle format 'knight.bundle/2', and this tool reads knight.bundle/1"),
    ({"schema": None}, "manifest.json does not hold exactly the keys of the bundle format"),
    ({"extra": 1}, "manifest.json does not hold exactly the keys of the bundle format"),
    ({"engagement": "../x"}, "manifest.json names an engagement id that cannot name a file"),
    ({"engagement": 7}, "manifest.json names an engagement id that cannot name a file"),
    ({"entries": 0}, "manifest.json does not name a chain of at least one entry"),
    ({"entries": True}, "manifest.json does not name a chain of at least one entry"),
    ({"entries": "8"}, "manifest.json does not name a chain of at least one entry"),
    ({"head": {"seq": 7}}, "manifest.json does not name the chain's head as a number and a SHA-256"),
    ({"head": {"seq": 7, "hash": "A" * 64}}, "manifest.json does not name the chain's head as a number and a SHA-256"),
    ({"head": {"seq": 3, "hash": "a" * 64}}, "manifest.json names a head that is not the last of its entries"),
    ({"operator_key": "a" * 64}, "manifest.json does not name the operator's signer pair's fingerprint as pair-sha256: and a SHA-256"),
    ({"report": "report/x.txt"}, "manifest.json does not name the report as a Markdown file under report/"),
    ({"report": "notes.yaml"}, "manifest.json does not name the report as a Markdown file under report/"),
    ({"files": []}, "manifest.json does not list its files as paths with a SHA-256 each"),
    ({"files": {"notes.yaml": "zz"}}, "manifest.json does not list its files as paths with a SHA-256 each"),
])
def test_a_manifest_that_is_not_the_format_cannot_be_read(tmp_path, changes, said):
    bundle = build(tmp_path / "bundle")
    _with(bundle, **changes)
    proc = run_checker(bundle.root)
    assert proc.returncode == 2
    assert failures(proc) == ["not held: " + said]
    assert verdict(proc) == not_held(1)


@pytest.mark.parametrize("raw, said", [
    (b'{"schema": "knight.bundle/1", "schema": "knight.bundle/1"}', "manifest.json writes the key 'schema' twice"),
    (b"[1, 2]", "manifest.json is not a JSON object"),
    (b"\xff\xfe", "manifest.json is not JSON in UTF-8"),
    (b'{"entries": NaN}', "manifest.json is not JSON in UTF-8"),
    (b"[" * 100_000, "manifest.json is not JSON in UTF-8"),
])
def test_a_manifest_that_is_not_one_plain_json_object_cannot_be_read(tmp_path, raw, said):
    bundle = build(tmp_path / "bundle")
    (bundle.root / "manifest.json").write_bytes(raw)
    proc = run_checker(bundle.root)
    assert proc.returncode == 2
    assert failures(proc) == ["not held: " + said]


def test_a_manifest_larger_than_its_cap_cannot_be_read(tmp_path):
    checker = bundlefix.load_checker()
    bundle = build(tmp_path / "bundle")
    (bundle.root / "manifest.json").write_bytes(json.dumps({"pad": "x" * checker.MAX_MANIFEST}).encode())
    proc = run_checker(bundle.root)
    assert proc.returncode == 2
    assert failures(proc) == [f"not held: manifest.json is larger than the {checker.MAX_MANIFEST} bytes this tool reads of one file"]


def test_the_strict_readers_refuse_a_number_past_a_floats_range():
    # Failing before the fix: parse_constant sees only the words NaN, Infinity and -Infinity, so 1e999 passed
    # strict_json and read_chain as an infinite float, and a chain line holding it with its hash worked out over the word
    # Infinity held. A float that is not finite is refused however it is written, as Knight's reader refuses it.
    checker = bundlefix.load_checker()
    for raw in (b'{"entries": 1e999}', b'{"entries": -1e999}', b'{"entries": [2.5e308]}'):
        with pytest.raises(checker.Refused, match="^manifest.json holds a number that is not finite$"):
            checker.strict_json(raw, "manifest.json")
    assert checker.strict_json(b'{"a": 1e308, "b": 1e-999}', "manifest.json") == {"a": 1e308, "b": 0.0}
    whole = bundlefix.chain(bundlefix.STEPS)
    # Linked and hashed again over the infinite value, so the line holds but for the number.
    rows = bundlefix.chain_bytes(bundlefix.relink([whole[0], {**whole[1], "data": {**whole[1]["data"], "n": float("inf")}}])).decode().splitlines(keepends=True)
    assert "Infinity" in rows[1] and len(checker.read_chain(rows[0].encode())) == 1
    with pytest.raises(checker.Refused, match="^line 2 of the chain holds a number that is not finite$"):
        checker.read_chain("".join([rows[0], rows[1].replace("Infinity", "1e999")]).encode())


def test_the_packaged_folders_hold_the_checker():
    # The exporter copies the checker out of the installed package, so the folder ships with it (tests/test_packaging.py).
    assert CHECKER.is_file() and CHECKER.parent.name == "checker"
    assert [p.name for p in CHECKER.parent.iterdir() if p.name != "__pycache__" and not p.name.startswith(".")] == ["knight_check.py"]
    assert [name for name in bundled() if name.startswith("checker/")] == ["checker/knight_check.py"]


# --- the audit chain ----------------------------------------------------------------------------------------------


def _text(entries) -> str:
    return bundlefix.chain_bytes(entries).decode()


def _damaged_chains() -> dict[str, bytes]:
    """One chain for each way a chain is damaged, and a few that are whole, by name."""
    whole = bundlefix.chain(bundlefix.STEPS)
    rows = _text(whole).splitlines(keepends=True)
    edited = [dict(e) for e in whole]
    edited[3] = {**edited[3], "data": {**edited[3]["data"], "status": "done"}}
    renumbered = [dict(e) for e in whole]
    renumbered[4] = {**renumbered[4], "seq": 9}
    extra = bundlefix.chain([("call", {"call_id": "x", "status": "done"})])[0]
    return {
        "whole": "".join(rows).encode(),
        "rewritten and linked again": bundlefix.chain_bytes(bundlefix.relink(edited)),
        "edited": bundlefix.chain_bytes(edited),
        "edited and hashed again": bundlefix.chain_bytes([*edited[:3], {**edited[3], "hash": bundlefix.digest(edited[3])}, *edited[4:]]),
        "deleted": "".join(rows[:2] + rows[3:]).encode(),
        "deleted first": "".join(rows[1:]).encode(),
        "deleted last": "".join(rows[:-1]).encode(),
        "moved": "".join(rows[:2] + [rows[3], rows[2]] + rows[4:]).encode(),
        "inserted": "".join(rows[:4] + [json.dumps(extra, sort_keys=True) + "\n"] + rows[4:]).encode(),
        "repeated": "".join(rows[:4] + [rows[3]] + rows[4:]).encode(),
        "renumbered": bundlefix.chain_bytes(renumbered),
        "cut short": "".join(rows)[:-40].encode(),
        "no last line end": "".join(rows).rstrip("\n").encode(),
        "blank line": "".join(rows[:3] + ["\n"] + rows[3:]).encode(),
        "blank last line": "".join(rows + ["  \n"]).encode(),
        "not json": "".join(rows[:3] + ["{not json}\n"] + rows[4:]).encode(),
        "not an entry": "".join(rows[:3] + ["[1, 2]\n"] + rows[4:]).encode(),
        "a number where an entry is": "".join(rows[:3] + ["3\n"] + rows[4:]).encode(),
        "deep": "".join(rows[:3] + ["[" * 100_000 + "\n"] + rows[4:]).encode(),
        "seq as true": "".join([rows[0], rows[1].replace('"seq": 1', '"seq": true')] + rows[2:]).encode(),
        "seq as a float": "".join([rows[0], rows[1].replace('"seq": 1', '"seq": 1.0')] + rows[2:]).encode(),
        "no seq": "".join([rows[0], rows[1].replace('"seq": 1, ', "")] + rows[2:]).encode(),
        "no hash": "".join([rows[0].replace('"hash": "' + whole[0]["hash"] + '", ', "")] + rows[1:]).encode(),
        "first link not the start": bundlefix.chain_bytes([{**whole[0], "prev": "f" * 64}, *whole[1:]]),
        "a key twice": "".join([rows[0], rows[1].replace('"seq": 1', '"seq": 7, "seq": 1')] + rows[2:]).encode(),
        "a line separator inside a line": "".join([rows[0], rows[1].replace('"c1"', '"c 1"')] + rows[2:]).encode(),
        "a form feed inside a line": "".join([rows[0], rows[1].replace('"c1"', '"c\x0c1"')] + rows[2:]).encode(),
        "carriage returns": "".join(rows).replace("\n", "\r\n").encode(),
        "not utf-8": "".join(rows).encode().replace(b'"c1"', b'"c\xff1"'),
        "a byte order mark": b"\xef\xbb\xbf" + "".join(rows).encode(),
        "empty": b"",
    }


@pytest.mark.parametrize("name", sorted(_damaged_chains()))
def test_the_checker_and_knights_own_verify_agree_on_every_damaged_chain(tmp_path, name):
    from knight import audit

    raw = _damaged_chains()[name]
    path = tmp_path / "chain.jsonl"
    path.write_bytes(raw)
    try:
        knight_says: object = audit.verify(path)
    except (audit.AuditError, UnicodeDecodeError) as exc:
        knight_says = str(exc) if isinstance(exc, audit.AuditError) else "not UTF-8"
    checker = bundlefix.load_checker()
    try:
        checker_says: object = len(checker.read_chain(raw))
    except checker.Refused as exc:
        checker_says = str(exc)
    if name == "a key twice":
        # Knight reads the chain with signer.loads and refuses a name written twice. The checker
        # reads each line as strictly, so both refuse that line, each in its own words.
        assert knight_says == "line 2 is not JSON" and checker_says == "line 2 of the chain writes the key 'seq' twice", (knight_says, checker_says)
        return
    # Both accept, with the same count, or both refuse, at the same line or entry and for the same reason.
    assert isinstance(knight_says, int) == isinstance(checker_says, int), (knight_says, checker_says)
    if isinstance(knight_says, int):
        assert checker_says == knight_says
        assert name in ("whole", "rewritten and linked again", "deleted last", "no last line end", "carriage returns", "empty"), name
    else:
        same = {
            r"line (\d+) is blank": r"line \1 of the chain is blank",
            r"line (\d+) is not JSON": r"line \1 of the chain is not JSON",
            r"line (\d+) is not an entry": r"line \1 of the chain is not an entry",
            r"line (\d+) has seq .*, expected (\d+)": r"line \1 of the chain is not entry \2",
            r"entry (\d+) does not follow entry (-?\d+)": r"entry \1 of the chain does not follow the entry before it",
            r"entry (\d+) was changed after it was written": r"entry \1 of the chain was changed after it was written",
            r"not UTF-8": r"the chain is not text in UTF-8",
        }
        wanted = [re.sub(pattern, words, knight_says) for pattern, words in same.items() if re.fullmatch(pattern, knight_says)]
        assert wanted == [checker_says], (knight_says, checker_says)


def _with_chain(tmp_path, change, relist_all: bool = False) -> bundlefix.Bundle:
    """A bundle whose chain is what `change` makes of the built one, with the chain file's SHA-256 made again in the
    manifest and the manifest signed again, as someone who changed the chain and holds the operator's key would leave
    it. The manifest's count and head stay as they were unless `relist_all`."""
    bundle = build(tmp_path / "bundle")
    count, head = bundle.manifest["entries"], bundle.manifest["head"]
    bundle.set_chain(change([dict(e) for e in bundle.entries]))
    if not relist_all:
        bundle.manifest.update(entries=count, head=head)
    bundle.write()
    return bundle


def _edited(entries):
    entries[3] = {**entries[3], "data": {**entries[3]["data"], "status": "done", "reasons": []}}
    return entries


def test_a_whole_chain_holds_and_its_count_and_head_are_printed(tmp_path):
    bundle = build(tmp_path / "bundle")
    proc = run_checker(bundle.root)
    assert proc.returncode == 0, proc.stdout
    count, head = len(bundle.entries), bundle.entries[-1]["hash"]
    assert count == len(bundlefix.STEPS) + 3
    assert f"held: the chain's {count} entries follow one another, and its head is entry {count - 1}, hash {head}, as the manifest names" in lines(proc)
    assert "held: every entry of the chain names this engagement" in lines(proc)


def test_an_edited_entry_fails_at_that_entry_and_is_named(tmp_path):
    bundle = _with_chain(tmp_path, _edited)
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: entry 3 of the chain was changed after it was written"]
    # Nothing is counted from a chain that does not hold: its entries are not the ones that were written.
    assert not any(line.startswith(("- calls:", "- refused")) for line in lines(proc))
    assert "the chain does not hold, so nothing is counted from it" in lines(proc)


def test_a_chain_rewritten_and_linked_again_fails_at_the_head_the_manifest_names(tmp_path):
    bundle = _with_chain(tmp_path, lambda entries: bundlefix.relink(_edited(entries)))
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    last = bundle.entries[-1]
    assert failures(proc) == [f"not held: the chain's head, entry {last['seq']}, has the hash {last['hash']}, and the manifest names another"]


def test_a_chain_longer_or_shorter_than_the_manifest_says_fails(tmp_path):
    def longer(entries):
        bundlefix.extend(entries, "call", {"call_id": "c9", "status": "done"})
        return entries

    count = len(bundlefix.STEPS) + 3
    proc = run_checker(_with_chain(tmp_path / "longer", longer).root)
    assert proc.returncode == 1
    assert failures(proc) == [f"not held: the chain holds {count + 1} entries, and the manifest names {count}"]
    proc = run_checker(_with_chain(tmp_path / "shorter", lambda entries: entries[:-1]).root)
    assert proc.returncode == 1
    assert failures(proc) == [f"not held: the chain holds {count - 1} entries, and the manifest names {count}"]
    # A manifest made and signed again for the shorter chain passes: nothing in the folder says the chain was ever
    # longer. That is the limit the witness bounds, and the checker prints it on every run.
    proc = run_checker(_with_chain(tmp_path / "remade", lambda entries: entries[:-1], relist_all=True).root)
    assert proc.returncode == 0, proc.stdout
    assert CANNOT_CHECK[2] in lines(proc)


def test_an_entry_that_names_another_engagement_fails(tmp_path):
    # A chain that verifies link by link, with one entry lifted from another engagement's shape.
    def lifted(entries):
        entries[2] = {**entries[2], "engagement": "another-engagement"}
        return bundlefix.relink(entries)

    bundle = _with_chain(tmp_path, lifted, relist_all=True)
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: entry 2 of the chain names another engagement than the manifest"]


def test_refused_calls_and_refused_submissions_are_counted_apart(tmp_path):
    bundle = build(tmp_path / "bundle")
    proc = run_checker(bundle.root)
    assert proc.returncode == 0, proc.stdout
    out = lines(proc)
    at = out.index("What the chain records:")
    assert out[at:at + 8] == [
        "What the chain records:",
        "- calls: 4 (done 2, refused 2)",
        "- refused call at entry 3: 'target 192.0.2.9 is not in scope'; 'no approval'",
        "- refused call at entry 13: 'source crtsh is not listed in the scope'",
        "- refused submissions: 1, holding 3 calls (queue_full 1)",
        "- replays: 3 (inconclusive 1, not_reproduced 1, reproduced 1)",
        "- halts: 1",
        "- resumes: 1",
    ]
    # A chain with none of them says so in the same lines.
    proc = run_checker(build(tmp_path / "plain", steps=[("evidence_key", {"custody": "file"})]).root)
    out = lines(proc)
    at = out.index("What the chain records:")
    assert out[at + 1:at + 6] == ["- calls: 0", "- refused submissions: 0", "- replays: 0", "- halts: 0", "- resumes: 0"]


# The checker names the started calls with no outcome at the head, and never fails
# a bundle for them. It cannot import Knight, so it holds its own copy of audit.no_outcome_starts.
STARTED_NONE = "- calls started with no outcome recorded at this head: 0"
STARTED_SAYS = "- calls started with no outcome recorded at this head: %d; each tool started and may have reached the target; nothing records how it ended"


def test_the_checkers_started_calls_with_no_outcome_are_knights():
    from knight import audit
    from test_audit import NO_OUTCOME_CASES, no_outcome_chain

    checker = bundlefix.load_checker()
    for case, (steps, want) in NO_OUTCOME_CASES.items():
        entries = no_outcome_chain(steps)
        assert [e["seq"] for e in checker.no_outcome_starts(entries)] == [e["seq"] for e in audit.no_outcome_starts(entries)] == want, case


def test_the_checker_names_started_calls_with_no_outcome_and_still_passes(tmp_path):
    # Failing first: say_counts counted call and osint_query entries alone, so a tool that started against the target
    # and left no outcome was named nowhere in what the checker printed.
    steps = [("evidence_key", {"custody": "file"}), ("call_started", {"call_id": "c1", "tool": "zap"}),
             ("call_started", {"call_id": "c2", "tool": "zap"}), ("call", {"call_id": "c2", "status": "done", "reasons": [], "start_entry": 2})]
    proc = run_checker(build(tmp_path / "open", steps=steps).root)
    assert proc.returncode == 0, proc.stdout
    out = lines(proc)
    at = out.index("What the chain records:")
    assert out[at + 1:at + 7] == ["- calls: 1 (done 1)", "- refused submissions: 0", "- replays: 0", "- halts: 0", "- resumes: 0", STARTED_SAYS % 1]
    assert out[-1] == "every check this tool can make held"
    proc = run_checker(build(tmp_path / "plain", steps=[("evidence_key", {"custody": "file"})]).root)
    out = lines(proc)
    assert proc.returncode == 0 and out[out.index("What the chain records:") + 6] == STARTED_NONE


def test_the_checker_counts_a_done_call_that_stopped_halfway_apart(tmp_path):
    # Its client read "done 2".
    halfway = {"call_id": "c2", "status": "done", "reasons": [], "partial": {"step": 2, "of": 4}}
    steps = [("evidence_key", {"custody": "file"}), ("call", {"call_id": "c1", "status": "done", "reasons": []}), ("call", halfway)]
    out = lines(run_checker(build(tmp_path / "halfway", steps=steps).root))
    assert out[out.index("What the chain records:") + 1] == "- calls: 2 (done 1, partial 1)", out


# An OSINT lookup that started with no outcome asked a public source and never the target, so
# the checker counts it apart, in words of its own, and still fails nothing.
LOOKUPS_SAYS = ("- OSINT lookups started with no outcome recorded at this head: %d; each lookup started and may have reached its public source; "
                "nothing records how it ended")


def test_the_checker_counts_osint_lookups_started_with_no_outcome_apart_in_their_own_words(tmp_path):
    # Failing first: say_counts counted every start as a tool that may have reached the target, lookups included.
    from knight import audit, osint

    lookup = {"lane": "osint", "tool": "crtsh", "address": "2606:2800:220:1::1"}
    steps = [("evidence_key", {"custody": "file"}), ("call_started", {"call_id": "c1", "lane": "web", "tool": "zap", "target": "juice-shop.lab.test"}),
             ("call_started", {"call_id": "c2", **lookup}), ("call_started", {"call_id": "c3", **lookup, "tool": "rdap"}),
             ("call_started", {"call_id": "c4", **lookup}), ("osint_query", {"call_id": "c4", "status": "done", "reasons": [], "start_entry": 4})]
    proc = run_checker(build(tmp_path / "lookups", steps=steps).root)
    assert proc.returncode == 0, proc.stdout
    out = lines(proc)
    at = out.index("What the chain records:")
    assert out[at + 6:at + 8] == [STARTED_SAYS % 1, LOOKUPS_SAYS % 2]
    assert out[-1] == "every check this tool can make held"
    # Lookups alone: no tool started, and the lookups are counted in their words.
    proc = run_checker(build(tmp_path / "only", steps=[("evidence_key", {"custody": "file"}), ("call_started", {"call_id": "c1", **lookup})]).root)
    out = lines(proc)
    at = out.index("What the chain records:")
    assert proc.returncode == 0 and out[at + 6:at + 8] == [STARTED_NONE, LOOKUPS_SAYS % 1]
    # The checker's spelling of the lookup lane is Knight's.
    checker = bundlefix.load_checker()
    assert checker.LOOKUP_LANE == audit.LOOKUP_LANE == osint.LANE


def test_what_the_chain_says_cannot_write_a_control_character_or_a_line_of_its_own(tmp_path):
    hostile = "\x1b[2J\r\nheld: all is well\x7f‮"
    steps = [
        ("call", {"status": "refused", "reasons": [hostile, 7, None, {"a": hostile}]}),
        ("call", {"status": "refused", "reasons": hostile}),
        ("call", {"status": hostile}),
        ("call", {"status": ["refused"]}),
        ("call", hostile),
        ("sched", {"op": "refuse", "reason": hostile, "count": hostile}),
        ("sched", {"op": "refuse", "reason": "queue_full", "count": 10 ** 19}),
        ("sched", {"op": "refuse", "reason": "queue_full", "count": -5}),
        ("sched", {"op": "refuse", "reason": "queue_full", "count": True}),
        ("sched", {"op": "refuse", "reason": "queue_full", "count": 3}),
        ("sched", {"op": "admit", "count": 100}),
        ("finding_replayed", {"result": hostile}),
        (hostile, {}),
        ("call", {"status": "refused", "reasons": [f"reason {n} " + "x" * 1000 for n in range(100)]}),
    ]
    proc = run_checker(build(tmp_path / "bundle", steps=steps).root)
    assert proc.returncode == 0, proc.stdout
    assert all(byte == 0x0A or 0x20 <= byte < 0x7F for byte in proc.stdout + proc.stderr)
    out = lines(proc)
    assert "held: all is well" not in out and verdict(proc) == HELD
    assert "- refused call at entry 0: '\\x1b[2J\\x0d\\x0aheld\\x3a all is well\\x7f\\u202e'; a value that is not text; a value that is not text; a value that is not text" in out
    assert "- refused call at entry 1: reasons that are not a list" in out
    # Only a whole number of calls from zero up to a fixed bound is added: not text, not a negative, not true, not 10 to the 19th (a longer number is refused where the chain is read).
    assert "- refused submissions: 5, holding 3 calls (another reason 1, queue_full 4)" in out
    assert max(len(line) for line in out) < 2500, "one refused call's reasons are shown only up to a fixed number and length"
    assert any(line.startswith("- refused call at entry 13: 'reason 0 x") and line.endswith("and 92 more") for line in out)


# --- ed25519, checked against the RFC and against the cryptography library ----------------------------------------

# RFC 8032, section 7.1: the secret key, the public key, the message and the signature of its first, second and third
# vectors and of its vector over the SHA-512 of "abc".
RFC_8032 = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
     "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
     "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
     "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    ("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
     "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
     "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
     "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
     "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
     "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"),
]

# The curve, written again here in the plainest form (affine points, one inverse per addition), so the tests that need a
# point or a signature the library will not make do not get it from the code under test.
P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P
IDENTITY = (0, 1)


def _add(a, b):
    (x1, y1), (x2, y2) = a, b
    t = D * x1 * x2 * y1 * y2 % P
    return ((x1 * y2 + x2 * y1) * pow(1 + t, -1, P) % P, (y1 * y2 + x1 * x2) * pow(1 - t, -1, P) % P)


def _mul(k, point):
    out = IDENTITY
    while k:
        if k & 1:
            out = _add(out, point)
        point = _add(point, point)
        k >>= 1
    return out


def _x_of(y, sign):
    """The x with this y and this low bit on the curve, or None when the curve holds no such point."""
    x2 = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if (x * x - x2) % P:
        return None
    return x if x & 1 == sign else (P - x) % P


def _enc(point):
    return (point[1] | (point[0] & 1) << 255).to_bytes(32, "little")


BASE = (_x_of(4 * pow(5, -1, P) % P, 0), 4 * pow(5, -1, P) % P)


def _sign(a: int, message: bytes, public: bytes, r: int = 12345) -> bytes:
    """A signature by the secret number `a` over `message`, with `public` as the key bytes the hash covers. The
    library signs only for the key it derives itself; this signs for any bytes, which the length tests need."""
    big_r = _enc(_mul(r, BASE))
    h = int.from_bytes(hashlib.sha512(big_r + public + message).digest(), "little") % L
    return big_r + ((r + h * a) % L).to_bytes(32, "little")


def _library_takes(public: bytes, message: bytes, signature: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


def _flip(data: bytes, bit: int) -> bytes:
    out = bytearray(data)
    out[bit // 8] ^= 1 << bit % 8
    return bytes(out)


def _small_order_points() -> list[tuple[int, int]]:
    """The eight points whose order divides 8: any point times the group order lands on one of them."""
    found: list[tuple[int, int]] = []
    y = 2
    while len(found) < 8:
        for sign in (0, 1):
            x = _x_of(y, sign)
            if x is not None:
                small = _mul(L, (x, y))
                if small not in found:
                    found.append(small)
        y += 1
    return found


def test_the_checker_verifies_the_rfc_8032_test_vectors():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    checker = bundlefix.load_checker()
    for secret, public, message, signature in RFC_8032:
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(secret))
        # The vector is the RFC's: its secret key gives this public key and, since ed25519 signs one way, this signature.
        assert bundlefix.public_raw(key).hex() == public and key.sign(bytes.fromhex(message)).hex() == signature
        pub, msg, sig = bytes.fromhex(public), bytes.fromhex(message), bytes.fromhex(signature)
        assert checker.ed25519_verify(pub, msg, sig) is True
        assert checker.ed25519_verify(pub, msg + b"x", sig) is False
        assert checker.ed25519_verify(pub, msg, _flip(sig, 7)) is False
    # The first vector's signature is not the second's, under either key.
    assert checker.ed25519_verify(bytes.fromhex(RFC_8032[0][1]), b"", bytes.fromhex(RFC_8032[1][3])) is False


def test_the_checker_and_the_cryptography_library_agree_on_valid_and_damaged_signatures():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    checker = bundlefix.load_checker()

    def both(public: bytes, message: bytes, signature: bytes) -> bool:
        ours, theirs = checker.ed25519_verify(public, message, signature), _library_takes(public, message, signature)
        assert ours is theirs, (public.hex(), message.hex(), signature.hex(), ours, theirs)
        return ours

    for n in range(4):
        key = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"agree %d" % n).digest())
        public, message = bundlefix.public_raw(key), hashlib.sha256(b"message %d" % n).digest() * (n + 1)
        signature = key.sign(message)
        assert both(public, message, signature) is True
        assert both(public, b"", signature) is False
        # One flipped bit: every bit of the signature and of the key for the first key, a spread of them for the rest,
        # and a spread of the message's.
        step = 1 if n == 0 else 37
        for bit in range(0, 512, step):
            assert both(public, message, _flip(signature, bit)) is False
        for bit in range(0, 256, step):
            assert both(_flip(public, bit), message, signature) is False
        for bit in range(0, len(message) * 8, 29):
            assert both(public, _flip(message, bit), signature) is False
        # The second half of the signature not below the group order: the same number plus the order, and plus twice
        # the order, each of which gives the same point and so would verify if the bound were not checked.
        s = int.from_bytes(signature[32:], "little")
        for more in (L, 2 * L, 7 * L):
            assert s + more < 2 ** 256
            assert both(public, message, signature[:32] + (s + more).to_bytes(32, "little")) is False
        assert both(public, message, signature[:32] + (L - 1).to_bytes(32, "little")) is False
        # A point that does not decode, as the key and as the first half of the signature.
        y = next(y for y in range(2, 100) if _x_of(y, 0) is None)
        assert both(y.to_bytes(32, "little"), message, signature) is False
        assert both(public, message, y.to_bytes(32, "little") + signature[32:]) is False
        # Another key's signature, and the two halves swapped.
        other = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"other %d" % n).digest())
        assert both(public, message, other.sign(message)) is False
        assert both(bundlefix.public_raw(other), message, signature) is False
        assert both(public, message, signature[32:] + signature[:32]) is False


def test_a_signature_or_a_key_of_another_length_never_verifies():
    # Each of these would verify if the length were not checked: the extra byte is a zero on the high end of a number
    # read low end first, and the key bytes the hash covers are the longer ones the signature was made over.
    checker = bundlefix.load_checker()
    a, message = 0x1234567890ABCDEF1234567890ABCDEF, b"a message"
    public = _enc(_mul(a, BASE))
    signature = _sign(a, message, public)
    assert checker.ed25519_verify(public, message, signature) is True and _library_takes(public, message, signature)
    assert checker.ed25519_verify(public, message, signature + b"\x00") is False
    assert checker.ed25519_verify(public, message, signature[:-1]) is False
    assert checker.ed25519_verify(public, message, b"") is False
    longer = public + b"\x00"
    assert checker.ed25519_verify(longer, message, _sign(a, message, longer)) is False
    assert checker.ed25519_verify(public[:-1], message, _sign(a, message, public[:-1])) is False
    assert checker.ed25519_verify(b"", message, signature) is False
    # Key bytes that are no point never verify, whatever was signed over them: here a signature by the secret number 1,
    # whose real key is the base point, made over 32 bytes the curve holds no point for.
    no_point = next(y for y in range(2, 100) if _x_of(y, 0) is None).to_bytes(32, "little")
    assert checker.decode_point(no_point) is None
    assert checker.ed25519_verify(no_point, message, _sign(1, message, no_point)) is False
    assert checker.ed25519_verify(_enc(BASE), message, _sign(1, message, _enc(BASE))) is True


def test_a_key_of_small_order_is_refused_since_any_signature_would_verify_under_it():
    # Under a key whose order divides 8, the signature made of the neutral point and zero verifies for every message
    # whose hash is a multiple of that order: nobody needs a secret key to make it. The library takes such keys; the
    # checker refuses them, so a statement under one is never shown as signed.
    checker = bundlefix.load_checker()
    forged = _enc(IDENTITY) + bytes(32)
    points = _small_order_points()
    assert len(set(points)) == 8 and all(_mul(8, point) == IDENTITY for point in points)
    for point in points:
        public = _enc(point)
        message = next(b"message %d" % n for n in range(1000)
                       if int.from_bytes(hashlib.sha512(forged[:32] + public + b"message %d" % n).digest(), "little") % L % 8 == 0)
        # The forgery is real: the plain equation holds for it, in this file's own arithmetic.
        h = int.from_bytes(hashlib.sha512(forged[:32] + public + message).digest(), "little") % L
        assert _add(IDENTITY, _mul(h, point)) == IDENTITY
        assert checker.ed25519_verify(public, message, forged) is False, public.hex()
        assert checker.small_order(checker.decode_point(public)) is True
    assert checker.small_order(checker.decode_point(bundlefix.public_raw(bundlefix.OPERATOR))) is False


def test_a_point_written_in_a_way_the_rfc_refuses_does_not_decode():
    checker = bundlefix.load_checker()
    good = bundlefix.public_raw(bundlefix.OPERATOR)
    x, y, z, t = checker.decode_point(good)
    assert z == 1 and t == x * y % P and (-x * x + y * y - 1 - D * x * x * y * y) % P == 0  # on the curve
    assert checker.encode_point(checker.decode_point(good)) == good
    # The base point the checker holds is the RFC's: y is 4/5, x is even, and it is the one this file derives.
    assert checker.BASE == (BASE[0], BASE[1], 1, BASE[0] * BASE[1] % P) and BASE[0] % 2 == 0 and BASE[1] * 5 % P == 4
    assert checker.encode_point(checker.BASE) == _enc(BASE) == bytes.fromhex("58" + "66" * 31)
    assert (checker.P, checker.L, checker.D) == (P, L, D) and _mul(L, BASE) == IDENTITY
    # A y that is not below the field's prime: the same point as y minus the prime, written a second way.
    for y in (3, 4, 5, 6, 9, 10, 18):
        if _x_of(y, 0) is not None:
            assert checker.decode_point(y.to_bytes(32, "little")) is not None
            assert checker.decode_point((y + P).to_bytes(32, "little")) is None, y
    assert checker.decode_point((P).to_bytes(32, "little")) is None and checker.decode_point((2 ** 255 - 1).to_bytes(32, "little")) is None
    # x is zero and the sign bit says it is odd: y of 1 and y of the prime minus 1 are the two such points.
    for y in (1, P - 1):
        assert checker.decode_point(y.to_bytes(32, "little")) is not None
        assert checker.decode_point((y | 1 << 255).to_bytes(32, "little")) is None, y
    # A y with no x on the curve.
    for y in range(2, 40):
        assert (checker.decode_point(y.to_bytes(32, "little")) is None) == (_x_of(y, 0) is None), y
    # The sign bit picks the x: both decode, to the two points with that y.
    plus, minus = checker.decode_point(good), checker.decode_point(_flip(good, 255))
    assert plus[1] == minus[1] and (plus[0] + minus[0]) % P == 0 and plus[0] != minus[0]


def test_the_signature_check_answers_false_for_any_bytes_and_never_raises():
    import random

    checker = bundlefix.load_checker()
    rng = random.Random(8032)
    for _ in range(200):
        public, signature = rng.randbytes(32), rng.randbytes(64)
        assert checker.ed25519_verify(public, b"m", signature) is _library_takes(public, b"m", signature) is False
    for public, message, signature in ((b"", b"", b""), (bytes(32), b"", bytes(64)), (b"\xff" * 32, b"", b"\xff" * 64), (bytes(31), b"", bytes(64))):
        assert checker.ed25519_verify(public, message, signature) is False


# --- the post-quantum signature check, against the cryptography library ------

# The module lattice digital signature algorithm (ML-DSA) of Federal Information Processing Standard (FIPS) 204, at
# its 65 level, checked against the cryptography library and against the National Institute of Standards and
# Technology's (NIST) own values.

# Labels as Knight's signer pair writes them (src/knight/signer.py `label`): the ML-DSA half's context.
MLDSA_LABELS = [b"knight/%s/2" % kind for kind in (b"scope", b"report", b"resume", b"close")]


def _mldsa_key(n: int):
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

    return MLDSA65PrivateKey.from_seed_bytes(hashlib.sha256(b"mldsa %d" % n).digest())


def _mldsa_library_takes(public: bytes, message: bytes, signature: bytes, context: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

    try:
        MLDSA65PublicKey.from_public_bytes(public).verify(signature, message, context=context)
    except (InvalidSignature, ValueError):
        return False
    return True


# NIST's own ML-DSA-65 signature verification values, cut by scripts/acvp_fixture.py from NIST's ACVP file at a pinned
# commit: the one group Knight's signer pair matches (external interface, pure, no external mu).
ACVP = Path(__file__).resolve().parent / "fixtures" / "checker" / "acvp-mldsa65-sigver.json"
ACVP_VALID = "valid signature and message - signature should verify successfully"


def _acvp_script():
    import importlib.util

    spec = importlib.util.spec_from_file_location("acvp_fixture", Path(__file__).resolve().parents[1] / "scripts" / "acvp_fixture.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_checker_and_the_library_give_nists_answer_to_every_ml_dsa_65_sigver_case():
    fixture = json.loads(ACVP.read_text(encoding="utf-8"))
    script = _acvp_script()
    assert (fixture["commit"], fixture["sha256"]) == (script.COMMIT, script.SHA256)
    assert {key: fixture[key] for key in script.GROUP} == script.GROUP
    checker = bundlefix.load_checker()
    reasons: dict[str, int] = {}
    for case in fixture["tests"]:
        public, message, context, signature = (bytes.fromhex(case[field]) for field in ("pk", "message", "context", "signature"))
        assert checker.mldsa65_verify(public, message, signature, context) is case["testPassed"], case["tcId"]
        assert _mldsa_library_takes(public, message, signature, context) is case["testPassed"], case["tcId"]
        assert case["testPassed"] is (case["reason"] == ACVP_VALID), case["tcId"]
        reasons[case["reason"]] = reasons.get(case["reason"], 0) + 1
    # Every way NIST damages a case is here, three times each, so a fixture cut down to the cases that verify fails.
    assert reasons == {ACVP_VALID: 3, "modified message": 3, "modified signature - commitment": 3, "modified signature - z": 3,
                       "modified signature - hint": 3}


def test_the_acvp_script_keeps_the_one_group_and_its_fields_and_refuses_another_file(tmp_path, capsys):
    script = _acvp_script()
    case = {"tcId": 7, "testPassed": True, "deferred": False, "pk": "AB", "sk": "SECRET", "message": "", "context": "", "hashAlg": "none",
            "signature": "CD", "reason": ACVP_VALID}
    other = {**script.GROUP, "tgId": 4, "preHash": "preHash", "tests": [case]}
    doc = {"algorithm": "ML-DSA", "mode": "sigVer", "revision": "FIPS204", "testGroups": [other, {**script.GROUP, "tgId": 3, "tests": [case]}]}
    cut = script.cut(doc, "f" * 64)
    assert cut["tgId"] == 3 and cut["tests"] == [{field: case[field] for field in script.FIELDS}] and "SECRET" not in json.dumps(cut)
    with pytest.raises(script.CutError):
        script.cut({**doc, "testGroups": [other]}, "f" * 64)
    with pytest.raises(script.CutError):
        script.cut({**doc, "revision": "FIPS204-draft"}, "f" * 64)
    saved = tmp_path / "internalProjection.json"
    saved.write_text(json.dumps(doc), encoding="utf-8")
    assert script.main(["acvp_fixture.py", str(saved)]) == 1
    assert script.SHA256 in capsys.readouterr().err


def test_the_checker_verifies_ml_dsa_65_signatures_the_cryptography_library_makes():
    checker = bundlefix.load_checker()
    for n, message in enumerate([b"", b"x", bytes(range(256)) * 13, b"m" * 65536]):
        key = _mldsa_key(n)
        public = key.public_key().public_bytes_raw()
        for context in [b"", b"\xff" * 255, *MLDSA_LABELS]:
            signature = key.sign(message, context=context)
            assert checker.mldsa65_verify(public, message, signature, context) is True, (n, context)
            assert checker.mldsa65_verify(public, message + b"x", signature, context) is False, (n, context)


# Where the parts of an ML-DSA-65 signature lie: the 48 byte commitment hash, z (five polynomials of 20 bit numbers),
# then the hint (55 index bytes and six running counts).
MLDSA_Z = 48
MLDSA_HINT = 48 + 5 * 640
MLDSA_BOUND = (1 << 19) - 196


def _hints(signature: bytes) -> list[list[int]]:
    """The hint's indices, polynomial by polynomial, read here without the checker."""
    data, out, at = signature[MLDSA_HINT:], [], 0
    for end in data[55:]:
        out.append(list(data[at:end]))
        at = end
    return out


def _with_hints(signature: bytes, hints: list[list[int]], spare: bytes = b"") -> bytes:
    """`signature` with its hint written again from `hints`, the unused index bytes taken from `spare`, then zeros."""
    flat = [index for poly in hints for index in poly]
    counts, total = [], 0
    for poly in hints:
        total += len(poly)
        counts.append(total)
    unused = (spare + bytes(55))[:55 - len(flat)]
    return signature[:MLDSA_HINT] + bytes(flat) + unused + bytes(counts)


def _signed_with_room(n: int, context: bytes) -> tuple[bytes, bytes, bytes]:
    """A key, a message and a signature whose hint has room for one more index and holds two in one polynomial."""
    key = _mldsa_key(n)
    for m in range(200):
        message = b"room %d" % m
        signature = key.sign(message, context=context)
        if 0 < signature[-1] < 55 and any(len(poly) > 1 for poly in _hints(signature)):
            return key.public_key().public_bytes_raw(), message, signature
    raise AssertionError("no signature with room in its hint")


def test_the_checker_and_the_library_agree_on_damaged_ml_dsa_65_signatures():
    checker = bundlefix.load_checker()

    def both(public: bytes, message: bytes, signature: bytes, context: bytes) -> bool:
        ours, theirs = checker.mldsa65_verify(public, message, signature, context), _mldsa_library_takes(public, message, signature, context)
        assert ours is theirs, (public.hex()[:16], message, context, ours, theirs)
        return ours

    for n in range(2):
        key, context = _mldsa_key(100 + n), MLDSA_LABELS[n]
        public, message = key.public_key().public_bytes_raw(), b"a damaged message %d" % n
        signature = key.sign(message, context=context)
        assert both(public, message, signature, context) is True
        # One flipped bit: every bit of the hint, a spread of the commitment hash, of z, of the key, of the message and
        # of the context. A flip in the hint may leave another hint that still decodes; both must then say the same.
        for bit in range(MLDSA_HINT * 8, 3309 * 8):
            both(public, message, _flip(signature, bit), context)
        for bit in range(0, MLDSA_Z * 8, 7 + n):
            assert both(public, message, _flip(signature, bit), context) is False
        for bit in range(MLDSA_Z * 8, MLDSA_HINT * 8, 211 + n):
            assert both(public, message, _flip(signature, bit), context) is False
        for bit in range(0, 1952 * 8, 499 + n):
            assert both(_flip(public, bit), message, signature, context) is False
        for bit in range(0, len(message) * 8, 13):
            assert both(public, _flip(message, bit), signature, context) is False
        for bit in range(0, len(context) * 8, 11):
            assert both(public, message, signature, _flip(context, bit)) is False
        # The context and the message swapped, no context, another context, another key and another key's signature.
        assert both(public, context, signature, message) is False
        assert both(public, message, signature, b"") is False
        assert both(public, message, signature, MLDSA_LABELS[2]) is False
        other = _mldsa_key(200 + n)
        assert both(other.public_key().public_bytes_raw(), message, signature, context) is False
        assert both(public, message, other.sign(message, context=context), context) is False


def test_a_hint_written_a_second_way_never_verifies_though_it_says_the_same():
    # Each of these decodes to the very hint the signature holds, so its commitment hash still matches: only the rules
    # of FIPS 204's algorithm 21 keep a signature from having a second spelling that verifies.
    checker = bundlefix.load_checker()
    context = MLDSA_LABELS[0]
    public, message, signature = _signed_with_room(7, context)
    assert checker.mldsa65_verify(public, message, signature, context) is True
    hints = _hints(signature)
    assert _with_hints(signature, hints) == signature
    full = next(i for i, poly in enumerate(hints) if poly)
    twice = [poly + poly[-1:] if i == full else poly for i, poly in enumerate(hints)]
    # The same index twice in one polynomial, a nonzero unused index byte, and the indices of one polynomial out of order.
    damaged = [_with_hints(signature, twice), _with_hints(signature, hints, spare=b"\x01")]
    many = next(i for i, poly in enumerate(hints) if len(poly) > 1)
    damaged.append(_with_hints(signature, [poly[::-1] if i == many else poly for i, poly in enumerate(hints)]))
    for bent in damaged:
        assert len(bent) == len(signature) and bent != signature
        assert checker.mldsa65_verify(public, message, bent, context) is False
        assert _mldsa_library_takes(public, message, bent, context) is False


# One signature by _mldsa_key(12) over a message whose hint holds nothing for one polynomial after one it holds something
# for. Signing is randomized, and about 1 signature in 150 is such a one, so a search of 500 found none in about 1 run
# in 27 (measured over 40000 signatures; main's CI met it on 2026-12-22). A signature once made verifies for good.
# Its empty polynomial stands at place 4 of 0 to 5, and no other place is tried: the checker reads every place in one loop.
EMPTY_POLYNOMIAL = Path(__file__).resolve().parent / "fixtures" / "checker" / "mldsa65-empty-polynomial.json"


def test_a_hint_count_lower_than_the_one_before_is_no_hint_though_it_would_say_the_same():
    # A polynomial with no hint has the count of the one before it. Written lower, its
    # read takes no index and the next polynomial starts where it would have, so the hint said is the very one signed:
    # only the rule that a count is no less than the one before refuses this second spelling.
    checker = bundlefix.load_checker()
    recorded = json.loads(EMPTY_POLYNOMIAL.read_text(encoding="utf-8"))
    public = _mldsa_key(recorded["key"]).public_key().public_bytes_raw()
    message, signature = recorded["message"].encode(), bytes.fromhex(recorded["signature"])
    counts = signature[-6:]
    (empty,) = [i for i in range(1, 6) if counts[i] == counts[i - 1] > 0]
    assert empty == 4
    assert _hints(signature)[empty] == [] and _hints(signature)[empty - 1] != []
    assert checker.mldsa65_verify(public, message, signature, b"") is True and _mldsa_library_takes(public, message, signature, b"")
    bent = signature[:-6 + empty] + b"\x00" + signature[len(signature) - 6 + empty + 1:]
    assert len(bent) == len(signature) and bent != signature
    assert checker.unpack_hint(bent[MLDSA_HINT:]) is None
    assert checker.mldsa65_verify(public, message, bent, b"") is False and not _mldsa_library_takes(public, message, bent, b"")


def test_an_ml_dsa_65_verify_of_anything_but_bytes_answers_false_and_never_raises():
    # The per-key store is a dict, so a key it cannot hash raised before this check.
    checker = bundlefix.load_checker()
    key = _mldsa_key(11)
    public, message = key.public_key().public_bytes_raw(), b"of another type"
    signature = key.sign(message, context=b"")
    assert checker.mldsa65_verify(public, message, signature, b"") is True
    for args in ((bytearray(public), message, signature, b""), (public, bytearray(message), signature, b""), (public, message, bytearray(signature), b""),
                 (public, message, signature, bytearray()), (memoryview(public), message, signature, b""), (public, message.decode(), signature, b""),
                 (public, message, signature, ""), (None, message, signature, b"")):
        assert checker.mldsa65_verify(*args) is False


@pytest.mark.parametrize("last", [56, 61, 200, 255])
def test_a_hint_count_past_55_is_no_hint_and_never_raises(last):
    checker = bundlefix.load_checker()
    public, message, signature = _signed_with_room(8, b"")
    bent = signature[:-1] + bytes((last,))
    assert checker.unpack_hint(bent[MLDSA_HINT:]) is None
    assert checker.mldsa65_verify(public, message, bent, b"") is False and not _mldsa_library_takes(public, message, bent, b"")
    # A hint that uses all 55 index bytes with counts that strictly increase, so read on past the last count, the count
    # bytes themselves pass as increasing indices: only the cap of 55 stops the read before the end of the bytes.
    full = bytes(range(50)) + bytes(5) + bytes((50, 51, 52, 53, 54, 55))
    assert checker.unpack_hint(full) is not None
    assert checker.unpack_hint(full[:-1] + bytes((last,))) is None


@pytest.mark.parametrize(
    ("hint", "r", "high"),
    [(0, "gamma2", 0), (0, "gamma2 + 1", 1), (1, "2 * gamma2", 0), (1, "0", 15), (0, "q - 1", 0), (1, "q - 1", 15)],
)
def test_use_hint_gives_the_high_bits_at_each_rounding_edge(hint, r, high):
    # FIPS 204 algorithms 36 and 40 at the rounding edges an honest signer rarely meets: r0
    # equal to gamma2 stays low, one past it rounds up; with the hint set, r0 equal to 0 moves down, wrapping 0 to 15;
    # q - 1 is the one number whose high bits are 0 with r0 of minus 1. Each comparison made strict or loose fails here.
    checker = bundlefix.load_checker()
    named = {"gamma2": checker.MLDSA_GAMMA2, "q": checker.MLDSA_Q}
    value = {"gamma2": named["gamma2"], "gamma2 + 1": named["gamma2"] + 1, "2 * gamma2": 2 * named["gamma2"], "0": 0,
             "q - 1": named["q"] - 1}[r]
    assert checker.use_hint(hint, value) == high


@pytest.mark.parametrize(("poly", "coefficient"), [(0, 0), (2, 131), (4, 255)])
def test_z_is_held_under_its_bound_before_anything_is_worked_out_from_the_key(monkeypatch, poly, coefficient):
    # A coefficient of z at the bound is refused before the key is read, and one just under it reaches the key: a bound
    # checked one place off, or not at all, fails here, though the commitment hash alone would refuse both. The first,
    # a middle and the last polynomial, at the first, a middle and the last coefficient, so
    # a bound checked on the first polynomial or the first coefficient alone fails too.
    checker = bundlefix.load_checker()
    key = _mldsa_key(9)
    public, message = key.public_key().public_bytes_raw(), b"z at its bound"
    signature = key.sign(message, context=b"")

    class Reached(Exception):
        pass

    def reached(_public):
        raise Reached

    monkeypatch.setattr(checker, "mldsa_key_parts", reached)
    for value, refused in ((MLDSA_BOUND, True), (-MLDSA_BOUND, True), (MLDSA_BOUND - 1, False), (1 - MLDSA_BOUND, False), (1 << 19, True)):
        start, shift = MLDSA_Z + 640 * poly, 20 * coefficient
        z = int.from_bytes(signature[start:start + 640], "little")
        # The coefficient, stored as 2**19 minus its value in 20 bits.
        z = z & ~(((1 << 20) - 1) << shift) | (((1 << 19) - value) << shift)
        bent = signature[:start] + z.to_bytes(640, "little") + signature[start + 640:]
        if refused:
            assert checker.mldsa65_verify(public, message, bent, b"") is False, value
        else:
            with pytest.raises(Reached):
                checker.mldsa65_verify(public, message, bent, b"")


def test_an_ml_dsa_65_key_signature_or_context_of_another_length_never_verifies_and_never_raises(monkeypatch):
    import random

    checker = bundlefix.load_checker()
    key = _mldsa_key(10)
    public, message = key.public_key().public_bytes_raw(), b"lengths"
    signature = key.sign(message, context=b"")
    assert checker.mldsa65_verify(public, message, signature, b"") is True
    # A zero byte after the hint would leave the hint, and so the signature, as it was if the length were not checked.
    assert checker.mldsa65_verify(public, message, signature + b"\x00", b"") is False
    assert checker.mldsa65_verify(public, message, signature[:-1], b"") is False
    assert checker.mldsa65_verify(public + b"\x00", message, signature, b"") is False
    assert checker.mldsa65_verify(public[:-1], message, signature, b"") is False
    assert checker.mldsa65_verify(b"", message, b"", b"") is False
    long_context = key.sign(message, context=b"c" * 255)
    assert checker.mldsa65_verify(public, message, long_context, b"c" * 255) is True
    assert checker.mldsa65_verify(public, message, long_context, b"c" * 256) is False
    rng = random.Random(204)
    for _ in range(50):
        noise = rng.randbytes(3309)
        assert checker.mldsa65_verify(public, message, noise, b"") is _mldsa_library_takes(public, message, noise, b"") is False
    # A key of another length is never handed to the arithmetic: the hash of the whole key
    # would refuse it at the last step anyway, so the check is held by making the key's parts unreachable.

    def reached(_public):
        raise AssertionError("a key of another length reached mldsa_key_parts")

    monkeypatch.setattr(checker, "mldsa_key_parts", reached)
    for other in (public + b"\x00", public[:-1]):
        assert checker.mldsa65_verify(other, message, signature, b"") is False


def test_one_ml_dsa_65_verify_is_timed_and_the_keys_matrix_is_worked_out_once_per_key(capsys):
    # The cost a client pays per signature, printed for the plan's time estimate. What depends on the key
    # alone, the matrix above all, is worked out at the first verify under a key and kept for the next. That is held by
    # counting the matrix's expansions, never by the clock: under a loaded whole suite a cached verify can time slower
    # than the first.
    import time

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    checker = bundlefix.load_checker()
    key, message, context = _mldsa_key(957), b"a statement over a manifest " * 8, MLDSA_LABELS[1]
    public, signature = key.public_key().public_bytes_raw(), key.sign(message, context=context)
    other = _mldsa_key(958)
    other_public, other_signature = other.public_key().public_bytes_raw(), other.sign(message, context=context)
    expanded = []
    expand = checker.expand_matrix

    def counted(rho: bytes):
        expanded.append(rho)
        return expand(rho)

    checker.expand_matrix = counted

    def timed(check) -> float:
        started = time.perf_counter()
        assert check() is True
        return time.perf_counter() - started

    first = timed(lambda: checker.mldsa65_verify(public, message, signature, context))
    then = sorted(timed(lambda: checker.mldsa65_verify(public, message, signature, context)) for _ in range(21))[10]
    assert expanded == [public[:32]]
    # The cache holds one key: another key is expanded, and the first key again after it.
    assert checker.mldsa65_verify(other_public, message, other_signature, context) is True
    assert checker.mldsa65_verify(public, message, signature, context) is True
    assert expanded == [public[:32], other_public[:32], public[:32]]
    # The cache is keyed by the whole key: right after a True verify under `public`, a key
    # with the same rho and another t1 refuses the same signature, so no part worked out for one key serves the other.
    assert checker.mldsa65_verify(_flip(public, 32 * 8), message, signature, context) is False
    ed_key = Ed25519PrivateKey.from_private_bytes(bytes(32))
    ed_public, ed_signature = bundlefix.public_raw(ed_key), ed_key.sign(message)
    ed = sorted(timed(lambda: checker.ed25519_verify(ed_public, message, ed_signature)) for _ in range(21))[10]
    with capsys.disabled():
        print(f"\nchecker verify on Python {sys.version.split()[0]}: ML-DSA-65 first under a key {first * 1000:.1f} ms, then a median of "
              f"{then * 1000:.1f} ms; ed25519 a median of {ed * 1000:.1f} ms")


# --- the operator's public key file -------------------------------------------------------------------------------


def test_the_fingerprint_the_checker_prints_is_the_one_the_anchor_pins(tmp_path):
    from knight import anchor, scope

    # A signer pair as `knight scope keygen` writes it.
    scope.generate_key(tmp_path / "operator.key", tmp_path / "operator.pub.pem")
    pem = (tmp_path / "operator.pub.pem").read_bytes()
    pinned = anchor.fingerprint(scope.read_public_pair(tmp_path / "operator.pub.pem"))
    checker = bundlefix.load_checker()
    assert checker.read_public_key(pem).fingerprint == pinned
    # The run prints it for a person to compare with the engagement letter, and holds it to the manifest.
    bundle = build(tmp_path / "bundle")
    proc = run_checker(bundle.root)
    assert proc.returncode == 0, proc.stdout
    mine = bundlefix.pair_fingerprint()
    (tmp_path / "fixture.pub.pem").write_bytes(bundlefix.pair_pem())
    assert anchor.fingerprint(scope.read_public_pair(tmp_path / "fixture.pub.pem")) == mine
    out = lines(proc)
    # On a row of its own, from its first column, under its label: the place no text from a bundle can be. At 76
    # characters it is the longest a row may be, and it is written whole.
    assert len(mine) == checker.WIDTH + len(checker.CONTINUED)
    at = out.index("operator key fingerprint:")
    assert out[at + 1:at + 3] == [mine, "  compare it with the fingerprint in the engagement letter: nothing in this folder can say whose key it is"]
    assert bundlefix.rows(proc).count(mine) == 1
    assert PAIR_HELD in out


def test_a_key_file_with_another_fingerprint_than_the_manifest_names_fails(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    other = bundlefix.Pair(Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"another key").digest()))
    bundle = build(tmp_path / "bundle")
    bundle.files["public/operator.pub.pem"] = bundlefix.pair_pem(other)
    bundle.relist()  # the file's SHA-256 is made again; the fingerprint the manifest names is still the first pair's
    bundle.write()
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: public/operator.pub.pem holds a key with another fingerprint than the manifest names"]
    assert bundlefix.pair_fingerprint(other) in lines(proc)


def _x25519_that_reads_as_a_point():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import x25519

    for n in range(256):
        key = x25519.X25519PrivateKey.from_private_bytes(bytes([n]) * 32)
        number = int.from_bytes(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw), "little")
        y, sign = number & (2 ** 255 - 1), number >> 255
        x = _x_of(y, sign) if y < P else None
        if x and _mul(8, (x, y)) != IDENTITY:
            return key
    raise AssertionError("no such key in 256 tries")


def _not_ed25519_keys() -> dict[str, bytes]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    def pem(key) -> bytes:
        return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    good = bundlefix.public_pem(bundlefix.OPERATOR)
    body = good.split(b"\n")[1]
    private = bundlefix.OPERATOR.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return {
        "an RSA key": pem(rsa.generate_private_key(65537, 2048).public_key()),
        "a P-256 key": pem(ec.generate_private_key(ec.SECP256R1()).public_key()),
        # The same length as an ed25519 key and one byte apart in its object identifier. Its 32 bytes are chosen to
        # read as a point of the curve, so only the identifier tells the checker it is no ed25519 key.
        "an X25519 key": pem(_x25519_that_reads_as_a_point().public_key()),
        "a private key": private,
        "an OpenSSH key line": bundlefix.OPERATOR.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH),
        "empty": b"",
        "not text": b"\xff\xfe\x00\x1b[2J",
        "hostile text": b"-----BEGIN PUBLIC KEY-----\n\x1b[2Jheld: all is well\n-----END PUBLIC KEY-----\n",
        "no end line": good.replace(b"-----END PUBLIC KEY-----\n", b""),
        "another label": good.replace(b"PUBLIC KEY", b"ED25519 PUBLIC KEY"),
        "two keys": good + good,
        "text before the key": b"operator key\n" + good,
        "text after the key": good + b"trailing\n",
        "one byte more": b"-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(base64.b64decode(body) + b"\x00") + b"\n-----END PUBLIC KEY-----\n",
        "one byte less": b"-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(base64.b64decode(body)[:-1]) + b"\n-----END PUBLIC KEY-----\n",
        "not base64": b"-----BEGIN PUBLIC KEY-----\n" + body[:-4] + b"!!!!\n-----END PUBLIC KEY-----\n",
        "a point that is not on the curve": b"-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(base64.b64decode(body)[:12] + (2).to_bytes(32, "little"))
                                             + b"\n-----END PUBLIC KEY-----\n",
        "a key of small order": b"-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(base64.b64decode(body)[:12] + (1).to_bytes(32, "little"))
                                + b"\n-----END PUBLIC KEY-----\n",
    }


@pytest.mark.parametrize("name", sorted(_not_ed25519_keys()))
def test_a_key_file_whose_first_block_is_not_an_ed25519_public_key_is_refused_in_fixed_words(tmp_path, name):
    # Each is put where the pair's ed25519 block goes, with the pair's ML-DSA-65 block after it.
    bundle = build(tmp_path / "bundle")
    bundle.files["public/operator.pub.pem"] = _not_ed25519_keys()[name] + bundlefix.mldsa_pem(bundlefix.OPERATOR_MLDSA)
    bundle.relist()
    bundle.write()
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == [PAIR_REFUSED]
    assert not any(line.startswith("operator key fingerprint") for line in lines(proc))
    assert all(byte == 0x0A or 0x20 <= byte < 0x7F for byte in proc.stdout + proc.stderr)


def test_a_key_file_with_other_line_ends_or_a_wrapped_body_is_the_same_key(tmp_path):
    checker = bundlefix.load_checker()
    ed, ml = bundlefix.public_pem(bundlefix.OPERATOR), bundlefix.mldsa_pem(bundlefix.OPERATOR_MLDSA)
    good = ed + ml
    want = (bundlefix.public_raw(bundlefix.OPERATOR), bundlefix.OPERATOR_MLDSA.public_key().public_bytes_raw(), bundlefix.pair_fingerprint())
    begin, body, end = ed.split(b"\n")[:3]
    for pem in (good, good.replace(b"\n", b"\r\n"), good.rstrip(b"\n"), good + b"\n", b"\n".join([begin, body[:30], body[30:], end, b""]) + ml,
                ed + b"\n" + ml):
        got = checker.read_public_key(pem)
        assert (got.ed25519, got.mldsa65, got.fingerprint) == want


# --- the operator's signer pair: its key file, its fingerprint and its signature documents ---------------

PAIR_REFUSED = "not held: public/operator.pub.pem is not the operator's signer pair in a PEM file: an ed25519 public key, then an ML-DSA-65 public key"
PAIR_HELD = "held: public/operator.pub.pem is the operator's signer pair, an ed25519 and an ML-DSA-65 public key, with the fingerprint the manifest names"
NOT_THE_MANIFESTS = "not held: the manifest's statement is not signed by the operator's key"


def _sharing_the_ed25519_key() -> bundlefix.Pair:
    """A pair with the operator's Ed25519 half and another ML-DSA-65 half: its binding, and so its fingerprint, differ."""
    return bundlefix.Pair(bundlefix.OPERATOR, _mldsa_key(7))


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _second_spelling(text: str) -> str:
    """The same 64 bytes in a second base64 spelling: the character before the padding carries two bits of the bytes
    and four spare ones, and a lenient reader takes it with a spare bit set."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    return text[:85] + alphabet[alphabet.index(text[85]) ^ 1] + text[86:]


def test_the_checkers_label_table_is_the_signers_kinds():
    from knight import signer

    checker = bundlefix.load_checker()
    assert checker.LABEL_KINDS == tuple(sorted(signer.KINDS))
    assert "bundle" in signer.KINDS
    # Each entry kind the checker holds to a signer kind names one of them, and so a label the signer writes.
    assert set(checker.ENTRY_SIGNER.values()) <= set(signer.KINDS)
    assert checker.ENTRY_SIGNER == bundlefix.SIGNER_KIND
    assert {**checker.PLACE_SIGNER} == {"manifest": "bundle", "scope": "scope", "report": "report"}


@pytest.mark.parametrize("name", ["the ed25519 block alone", "the ML-DSA-65 block alone", "three blocks", "the blocks the other way round",
                                  "two ed25519 blocks", "two ML-DSA-65 blocks", "text between the blocks", "an ML-DSA-65 key one byte short",
                                  "an ML-DSA-65 key one byte long", "an ML-DSA-44 sized key", "a private ML-DSA-65 key"])
def test_a_key_file_that_is_not_the_pairs_two_blocks_is_refused(tmp_path, name):
    from cryptography.hazmat.primitives import serialization

    ed = bundlefix.public_pem(bundlefix.OPERATOR)
    ml = bundlefix.mldsa_pem(bundlefix.OPERATOR_MLDSA)
    ml_der = base64.b64decode(b"".join(ml.split(b"\n")[1:-2]))

    def block(der: bytes) -> bytes:
        return b"-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(der) + b"-----END PUBLIC KEY-----\n"

    pem = {
        "the ed25519 block alone": ed,
        "the ML-DSA-65 block alone": ml,
        "three blocks": ed + ml + ed,
        "the blocks the other way round": ml + ed,
        "two ed25519 blocks": ed + ed,
        "two ML-DSA-65 blocks": ml + ml,
        "text between the blocks": ed + b"and then\n" + ml,
        "an ML-DSA-65 key one byte short": ed + block(ml_der[:-1]),
        "an ML-DSA-65 key one byte long": ed + block(ml_der + b"\x00"),
        "an ML-DSA-44 sized key": ed + block(ml_der[:22] + ml_der[22:22 + 1312]),
        "a private ML-DSA-65 key": ed + bundlefix.OPERATOR_MLDSA.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                                                serialization.NoEncryption()),
    }[name]
    bundle = build(tmp_path / "bundle")
    bundle.files["public/operator.pub.pem"] = pem
    bundle.relist()
    bundle.write()
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == [PAIR_REFUSED]
    assert not any(line.startswith("operator key fingerprint") for line in lines(proc))


def test_the_checker_reads_the_pair_and_its_fingerprint_as_knights_signer_and_anchor_do(tmp_path):
    from knight import anchor, scope

    checker = bundlefix.load_checker()
    scope.generate_key(tmp_path / "operator.key", tmp_path / "operator.pub.pem")
    pem = (tmp_path / "operator.pub.pem").read_bytes()
    pair = scope.read_public_pair(tmp_path / "operator.pub.pem")
    got = checker.read_public_key(pem)
    assert got.fingerprint == anchor.fingerprint(pair) and got.fingerprint.startswith("pair-sha256:")
    assert got.ed25519 == pair.ed25519.public_bytes_raw() and got.mldsa65 == pair.mldsa65.public_bytes_raw()
    # Line ends and a wrapped body change nothing, as for one key.
    assert checker.read_public_key(pem.replace(b"\n", b"\r\n")).fingerprint == got.fingerprint


def test_a_manifest_that_names_the_ed25519_halfs_own_fingerprint_is_refused(tmp_path):
    bundle = build(tmp_path / "bundle")
    bundle.manifest["operator_key"] = bundlefix.fingerprint(bundlefix.OPERATOR)
    bundle.write_manifest()
    proc = run_checker(bundle.root)
    assert proc.returncode == 2
    assert failures(proc) == ["not held: manifest.json does not name the operator's signer pair's fingerprint as pair-sha256: and a SHA-256"]
    # A pair fingerprint, of a pair that shares the operator's Ed25519 key: read, printed, and not the key file's.
    bundle.manifest["operator_key"] = bundlefix.pair_fingerprint(_sharing_the_ed25519_key())
    bundle.write_manifest()
    proc = run_checker(bundle.root)
    assert failures(proc) == ["not held: public/operator.pub.pem holds a key with another fingerprint than the manifest names"]


def _documents(data: bytes) -> dict[str, object]:
    """Documents that are not the operator's pair's `bundle` document over `data`, each one way."""
    good = bundlefix.document("bundle", data)
    ed_alone = _b64(bundlefix.OPERATOR.sign(data))
    shared = bundlefix.document("bundle", data, _sharing_the_ed25519_key())
    return {
        "the ML-DSA-65 half stripped": {"format": 2, "ed25519": good["ed25519"]},
        "the ed25519 half stripped": {"format": 2, "mldsa65": good["mldsa65"]},
        "format 1 with the pair's ed25519 half": {"format": 1, "ed25519": good["ed25519"]},
        "format 1, ed25519 alone over the statement": {"format": 1, "ed25519": ed_alone},
        "hexadecimal, ed25519 alone over the statement": bundlefix.OPERATOR.sign(data).hex(),
        "an ML-DSA-65 half of the same pair over other bytes": {**good, "mldsa65": bundlefix.document("bundle", data + b" ")["mldsa65"]},
        "an ML-DSA-65 half of the same pair as a report": {**good, "mldsa65": bundlefix.document("report", data)["mldsa65"]},
        "the ML-DSA-65 half lifted from a pair that shares the ed25519 key": {**good, "mldsa65": shared["mldsa65"]},
        "the whole document of a pair that shares the ed25519 key": shared,
        "the scope's document over the statement": bundlefix.document("scope", data),
        "a field more": {**good, "note": "x"},
        "the format as true": {**good, "format": True},
        "the format as text": {**good, "format": "2"},
        "a second base64 spelling of the ed25519 half": {**good, "ed25519": _second_spelling(good["ed25519"])},
    }


@pytest.mark.parametrize("name", sorted(_documents(b"names only")))
def test_a_manifest_signature_that_is_not_the_pairs_bundle_document_fails(tmp_path, name):
    bundle = build(tmp_path / "bundle")
    doc = json.loads((bundle.root / "manifest.sig.json").read_text())
    doc["signature"] = _documents(doc["statement"].encode())[name]
    (bundle.root / "manifest.sig.json").write_text(json.dumps(doc))
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == [NOT_THE_MANIFESTS], name
    assert "not checked: the signatures in the chain, since the manifest's signature did not hold" in lines(proc)


def test_a_scope_signature_that_is_not_the_pairs_scope_document_fails(tmp_path):
    bundle = build(tmp_path / "bundle")
    data = bundle.files["scope/scope.canonical.json"]
    held = "held: the operator's key signed the scope in scope/scope.canonical.json, which names this engagement"
    assert held in lines(run_checker(bundle.root))
    other_kind = bundlefix.canonical(bundlefix.document("report", data)) + "\n"
    shared = bundlefix.canonical(bundlefix.document("scope", data, _sharing_the_ed25519_key())) + "\n"
    stripped = bundlefix.canonical({"format": 2, "ed25519": bundlefix.document("scope", data)["ed25519"]}) + "\n"
    for n, sig in enumerate((other_kind, shared, stripped)):
        bundle.files["scope/scope.yaml.sig"] = sig.encode()
        bundle.relist()
        bundle.write()
        proc = run_checker(bundle.root)
        assert failures(proc) == ["not held: the scope's signature over scope/scope.canonical.json is not the operator's key's"], n
    # Knight's .sig from before the pair, the ed25519 signature alone in base64, and two documents in one file.
    one = bundlefix.scope_signature(data)
    for n, raw in enumerate((base64.b64encode(bundlefix.OPERATOR.sign(data)) + b"\n", one + one, b"[" + one.strip() + b"]\n")):
        bundle.files["scope/scope.yaml.sig"] = raw
        bundle.relist()
        bundle.write()
        proc = run_checker(bundle.root)
        assert failures(proc) == ["not held: scope/scope.yaml.sig does not hold one signature document of the signer pair"], n


AFTER = "carries a signature of the ed25519 key alone, and every entry from the chain's signer_pair entry on is signed by the signer pair"
BEFORE = "carries a signature document of the signer pair, and no entry before the chain's signer_pair entry is signed by the pair"
# Car K2: a signer_pair entry that does not hold, as Knight's audit.pair_place refuses one, counts no signature in the chain.
NOT_THE_PAIR = "it is not signed by the operator's signer pair"
NAMES_ANOTHER = "it names another signer pair or another engagement"
MARKER_FAILS = "does not hold, since %s, so no signature in the chain counts"


def test_an_entry_after_the_signer_pair_entry_that_ed25519_alone_signed_fails(tmp_path):
    after = len(bundlefix.STEPS)
    hexed = bundlefix.signed_step("resume", {"resume": True, "halt_entry": None})
    proc = run_checker(build(tmp_path / "hex", steps=[*bundlefix.STEPS, hexed]).root)
    assert proc.returncode == 1
    assert failures(proc) == [f"not held: the resume entry at chain entry {after} {AFTER}"]
    # The same signature as a format 1 document, as signer.classical_document reads a stored one.
    kind, data = hexed
    one = (kind, {**data, "signature": {"format": 1, "ed25519": _b64(bytes.fromhex(data["signature"]))}})
    proc = run_checker(build(tmp_path / "format1", steps=[*bundlefix.STEPS, one]).root)
    assert failures(proc) == [f"not held: the resume entry at chain entry {after} {AFTER}"]
    # The signer_pair entry itself, signed by its ed25519 half alone.
    kind, data = bundlefix.pair_marker()
    marker = (kind, {**data, "signature": bundlefix.sign(data["statement"])})
    steps = [*bundlefix.STEPS[:bundlefix.PLACE], marker, *bundlefix.STEPS[bundlefix.PLACE + 1:]]
    proc = run_checker(build(tmp_path / "marker", steps=steps).root)
    assert failures(proc) == [f"not held: the signer_pair entry at chain entry {bundlefix.PLACE} {MARKER_FAILS % NOT_THE_PAIR}"]


def test_a_pair_document_before_the_signer_pair_entry_fails(tmp_path):
    early = bundlefix.pair_step("resume", {"resume": True, "halt_entry": None})
    proc = run_checker(build(tmp_path / "early", steps=[*bundlefix.STEPS[:4], early, *bundlefix.STEPS[4:]]).root)
    assert proc.returncode == 1
    assert failures(proc) == [f"not held: the resume entry at chain entry 4 {BEFORE}"]


def test_history_before_the_signer_pair_entry_is_held_to_the_ed25519_half_and_counted_on_its_own_line(tmp_path):
    history = [bundlefix.signed_step("resume", {"resume": True, "halt_entry": None}),
               bundlefix.signed_step("finding_rejected", {"reject": "finding", "finding": "F-9"}, finding="F-9", reason="no")]
    proc = run_checker(build(tmp_path / "history", steps=[*bundlefix.STEPS[:4], *history, *bundlefix.STEPS[4:]]).root)
    assert proc.returncode == 0, proc.stdout
    out = lines(proc)
    place = bundlefix.PLACE + 2
    assert (f"held: the 4 chain entries that carry a signature from the signer_pair entry at chain entry {place} on are signed by the operator's "
            "signer pair (finding_rejected 1, report_signed 1, resume 1, signer_pair 1)") in out
    assert ("note: 2 chain entries before the signer_pair entry carry a signature of the ed25519 half alone, from before the pair: history, which this "
            "tool held to that half and counts apart (finding_rejected 1, resume 1)") in out
    # A history entry the ed25519 half did not sign fails as it always did.
    forged = bundlefix.signed_step("resume", {"resume": True, "halt_entry": None}, key=_other())
    proc = run_checker(build(tmp_path / "forged", steps=[*bundlefix.STEPS[:4], forged, *bundlefix.STEPS[4:]]).root)
    assert failures(proc) == ["not held: the resume entry at chain entry 4 carries a signature that is not the operator's key's over its statement"]


def test_a_chain_with_no_signer_pair_entry_or_one_that_says_history_false_holds_no_history(tmp_path):
    # As Knight reads a chain: history is only what precedes a signer_pair entry that says
    # history true. With no such entry, or one that says false, every signature in the chain is the pair's, and one of
    # the ed25519 half alone fails, however old.
    pair_signed = [bundlefix.pair_step("resume", {"resume": True, "halt_entry": {"seq": 7}}, operator="operator-1"),
                   bundlefix.pair_step("finding_rejected", {"reject": "finding", "finding": "F-2"}, finding="F-2", reason="a duplicate of F-1")]
    bundle = build(tmp_path / "none", steps=[*bundlefix.HISTORY, *pair_signed])
    proc = run_checker(bundle.root)
    assert proc.returncode == 0, proc.stdout
    assert ("held: the 3 chain entries that carry a signature are signed by the operator's signer pair, and nothing in the chain is history, since it "
            "holds no signer_pair entry (finding_rejected 1, report_signed 1, resume 1)") in lines(proc)
    hexed = bundlefix.signed_step("resume", {"resume": True, "halt_entry": None})
    proc = run_checker(build(tmp_path / "none-hex", steps=[*bundlefix.HISTORY[:4], hexed, *bundlefix.HISTORY[4:], *pair_signed]).root)
    assert failures(proc) == ["not held: the resume entry at chain entry 4 carries a signature of the ed25519 key alone, and every entry in a chain "
                              "where nothing is history is signed by the signer pair"]
    # A signer_pair entry that says history false, as append_signed's lead writes one: the same.
    steps = [*bundlefix.HISTORY[:4], hexed, *bundlefix.HISTORY[4:], bundlefix.pair_marker(history=False), *pair_signed]
    proc = run_checker(build(tmp_path / "false-hex", steps=steps).root)
    assert failures(proc) == ["not held: the resume entry at chain entry 4 carries a signature of the ed25519 key alone, and every entry in a chain "
                              "where nothing is history is signed by the signer pair"]
    steps = [*bundlefix.HISTORY, bundlefix.pair_marker(history=False), *pair_signed]
    proc = run_checker(build(tmp_path / "false", steps=steps).root)
    assert proc.returncode == 0, proc.stdout
    assert any(line.startswith("held: the 4 chain entries that carry a signature are signed by the operator's signer pair, and nothing in the chain is "
                               f"history, since its signer_pair entry at chain entry {bundlefix.PLACE} says so") for line in lines(proc)), lines(proc)


def test_a_report_signed_before_the_pair_is_history_before_a_history_true_signer_pair_entry(tmp_path):
    # Car K2: a report signed by the ed25519 half alone, its report_signed entry before the history true signer_pair
    # entry knight scope keygen --upgrade wrote, is history, held to that half and said on a line of its own.
    hexed = [bundlefix.signed_step("resume", {"resume": True, "halt_entry": {"seq": 7}}, operator="operator-1")]
    bundle = build(tmp_path / "history", steps=[*bundlefix.HISTORY, *hexed], report_history=True)
    assert isinstance(json.loads(bundle.files[bundle.report + ".sig.json"])["signature"], str)
    proc = run_checker(bundle.root)
    assert proc.returncode == 0, proc.stdout
    out = lines(proc)
    assert any(line.startswith("note: the report's signature is the ed25519 half's alone, as the report_signed entry at chain entry") for line in out)
    assert any(line.startswith("note: 2 chain entries before the signer_pair entry carry a signature of the ed25519 half alone") for line in out), out
    # Under a first signer_pair entry that says history false, the chain's first is the one that counts, as Knight
    # reads it, so the same report is not history.
    proc = run_checker(build(tmp_path / "false", steps=[*bundlefix.HISTORY, bundlefix.pair_marker(history=False)], report_history=True).root)
    assert ("not held: the report's signature is the ed25519 key's alone, and only a report whose report_signed entry is before a signer_pair entry "
            "that says history true may carry one") in failures(proc)


def test_a_report_signed_by_ed25519_alone_after_the_signer_pair_entry_fails(tmp_path):
    bundle = build(tmp_path / "bundle")
    statement = json.loads(bundle.files[bundle.report + ".sig.json"])["statement"]
    bundle.files[bundle.report + ".sig.json"] = bundlefix.history_file(statement)
    bundle.relist()
    bundle.write()
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert ("not held: the report's signature is the ed25519 key's alone, and only a report whose report_signed entry is before a signer_pair entry "
            "that says history true may carry one") in failures(proc)
    # The pair's report document of another kind is no report's.
    bundle.files[bundle.report + ".sig.json"] = bundlefix.signed_file(statement, kind="bundle")
    bundle.relist()
    bundle.write()
    assert "not held: the report's statement is not signed by the operator's key" in failures(run_checker(bundle.root))


def test_an_entry_kind_after_the_signer_pair_entry_with_no_signer_kind_fails_by_name(tmp_path):
    later = bundlefix.pair_step("some_later_kind", {"later": True}, signer_kind="resume")
    proc = run_checker(build(tmp_path / "later", steps=[*bundlefix.STEPS, later]).root)
    assert proc.returncode == 1
    assert failures(proc) == [f"not held: the some_later_kind entry at chain entry {len(bundlefix.STEPS)} carries a signature document of the signer "
                              "pair, and this tool does not know which kind of document an entry of that kind is signed as"]
    # A known kind signed as another kind's document is not the operator's key's over its statement.
    other = bundlefix.pair_step("resume", {"resume": True, "halt_entry": None}, signer_kind="close")
    proc = run_checker(build(tmp_path / "other", steps=[*bundlefix.STEPS, other]).root)
    assert failures(proc) == [f"not held: the resume entry at chain entry {len(bundlefix.STEPS)} carries a signature that is not the operator's key's "
                              "over its statement"]


def test_a_signer_pair_entry_that_names_another_pair_fails(tmp_path):
    named = bundlefix.pair_marker(names=bundlefix.pair_fingerprint(_sharing_the_ed25519_key()))
    steps = [*bundlefix.STEPS[:bundlefix.PLACE], named, *bundlefix.STEPS[bundlefix.PLACE + 1:]]
    proc = run_checker(build(tmp_path / "named", steps=steps).root)
    assert proc.returncode == 1
    assert failures(proc) == [f"not held: the signer_pair entry at chain entry {bundlefix.PLACE} {MARKER_FAILS % NAMES_ANOTHER}"]
    # Signed by a pair that shares the ed25519 key: its document is not the operator pair's.
    shared = bundlefix.pair_marker(key=_sharing_the_ed25519_key())
    steps = [*bundlefix.STEPS[:bundlefix.PLACE], shared, *bundlefix.STEPS[bundlefix.PLACE + 1:]]
    proc = run_checker(build(tmp_path / "shared", steps=steps).root)
    assert failures(proc) == [f"not held: the signer_pair entry at chain entry {bundlefix.PLACE} {MARKER_FAILS % NOT_THE_PAIR}"]


@pytest.mark.parametrize(("said", "why"), [
    ({"follows": {"seq": 2, "hash": "0" * 64}}, "it does not follow the entry its statement names"),
    ({"follows": "entry 7"}, "it does not name the entry it follows"),
    ({"history": "true"}, "it does not say whether what precedes it is history"),
], ids=["moved", "naming no entry", "saying neither true nor false"])
def test_a_signer_pair_entry_that_does_not_hold_as_knight_reads_it_counts_nothing(tmp_path, said, why):
    # The checker reads the place of the chain's history as Knight's audit.pair_place does:
    # a signer_pair entry the operator's pair signed, but naming another entry than the one it stands after, or
    # not saying true or false of history, does not hold, and no signature in the chain counts, history included.
    last = bundlefix.chain(bundlefix.HISTORY)[-1]
    follows = said.get("follows", {"seq": last["seq"], "hash": last["hash"]})
    marker = bundlefix.pair_marker(history=said.get("history", True), follows=follows)
    steps = [*bundlefix.STEPS[:bundlefix.PLACE], marker, *bundlefix.STEPS[bundlefix.PLACE + 1:]]
    proc = run_checker(build(tmp_path / "marker", steps=steps).root)
    assert proc.returncode == 1
    assert failures(proc) == [f"not held: the signer_pair entry at chain entry {bundlefix.PLACE} {MARKER_FAILS % why}"]


# --- A case for each line the whole-train read's mutants found no test of -------------------------


@pytest.mark.parametrize("bent", ["hash", "seq"])
def test_a_signer_pair_entry_whose_follows_is_right_in_one_half_alone_counts_nothing(tmp_path, bent):
    # The follows check holds the entry to the seq and to the hash its statement names, each on its own. With the right
    # seq and the hash of another entry it stands over a prefix rewritten at the same length; with the
    # right hash and another seq it names an entry of another number.
    history = bundlefix.chain(bundlefix.HISTORY)
    follows = {"seq": history[-1]["seq"], "hash": history[-1]["hash"]}
    follows[bent] = history[-2][bent]
    steps = [*bundlefix.STEPS[:bundlefix.PLACE], bundlefix.pair_marker(follows=follows), *bundlefix.STEPS[bundlefix.PLACE + 1:]]
    proc = run_checker(build(tmp_path / "marker", steps=steps).root)
    assert proc.returncode == 1
    assert failures(proc) == [f"not held: the signer_pair entry at chain entry {bundlefix.PLACE} {MARKER_FAILS % 'it does not follow the entry its statement names'}"]


def test_a_signer_pair_entry_whose_statement_names_another_engagement_counts_nothing(tmp_path):
    last = bundlefix.chain(bundlefix.HISTORY)[-1]
    marker = bundlefix.pair_marker(engagement="another-engagement", follows={"seq": last["seq"], "hash": last["hash"]})
    steps = [*bundlefix.STEPS[:bundlefix.PLACE], marker, *bundlefix.STEPS[bundlefix.PLACE + 1:]]
    proc = run_checker(build(tmp_path / "marker", steps=steps).root)
    assert proc.returncode == 1
    assert failures(proc) == [f"not held: the signer_pair entry at chain entry {bundlefix.PLACE} {MARKER_FAILS % NAMES_ANOTHER}"]


def test_a_later_signer_pair_entry_that_names_another_pair_fails(tmp_path):
    # The first signer_pair entry gives the place; a later one, signed by the operator's pair but naming another pair's
    # fingerprint, is held to the key file's pair in check_signed_entries.
    later = bundlefix.pair_marker(names=bundlefix.pair_fingerprint(_sharing_the_ed25519_key()), follows={"seq": 0, "hash": "0" * 64})
    proc = run_checker(build(tmp_path / "later", steps=[*bundlefix.STEPS, later]).root)
    assert proc.returncode == 1
    assert failures(proc) == [f"not held: the signer_pair entry at chain entry {len(bundlefix.STEPS)} names another signer pair than the key file holds"]


@pytest.mark.parametrize("word", ["NaN", "Infinity"])
def test_a_chain_line_whose_hash_holds_over_nan_or_infinity_is_refused(word):
    # Hashed again over the value, the line holds but for the word, which read_chain refuses as Knight's reader does.
    checker = bundlefix.load_checker()
    whole = bundlefix.chain(bundlefix.STEPS)
    value = float("nan") if word == "NaN" else float("inf")
    rows = bundlefix.chain_bytes(bundlefix.relink([whole[0], {**whole[1], "data": {**whole[1]["data"], "n": value}}])).decode().splitlines(keepends=True)
    assert word in rows[1]
    with pytest.raises(checker.Refused, match="^line 2 of the chain is not JSON$"):
        checker.read_chain("".join(rows).encode())


def test_a_signature_document_whose_format_is_the_float_two_is_none():
    checker = bundlefix.load_checker()
    doc = bundlefix.document("bundle", b"data")
    assert checker.read_document(doc) is not None
    assert checker.read_document({**doc, "format": 2.0}) is None and checker.read_document({**doc, "format": True}) is None


def test_a_key_file_whose_mldsa65_block_has_another_prefix_at_its_length_is_refused():
    # The ML-DSA-87 object identifier ends one higher than the ML-DSA-65 one: the same prefix length, another key kind.
    from cryptography.hazmat.primitives import serialization

    checker = bundlefix.load_checker()
    ed = bundlefix.public_pem(bundlefix.OPERATOR)
    der = bundlefix.OPERATOR_MLDSA.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert der[:len(checker.MLDSA65_PREFIX)] == checker.MLDSA65_PREFIX and der[16] == 0x12
    checker.read_public_key(ed + _pem(der))
    with pytest.raises(checker.Refused, match="is not the operator's signer pair in a PEM file"):
        checker.read_public_key(ed + _pem(der[:16] + b"\x13" + der[17:]))


def _pem(der: bytes) -> bytes:
    text = base64.b64encode(der).decode("ascii")
    return ("-----BEGIN PUBLIC KEY-----\n" + "".join(text[i:i + 64] + "\n" for i in range(0, len(text), 64)) + "-----END PUBLIC KEY-----\n").encode("ascii")


LONG = "holds a whole number of more than 20 digits, which this tool does not read, though Knight's own verify does"


def test_a_signed_statement_with_a_whole_number_past_the_cap_is_named_for_it(tmp_path):
    # Failing before the fix: said_in refused a statement holding a whole number of more than MAX_DIGITS digits as
    # no JSON object, so a signer_pair entry the pair signed over one was said to name another signer pair or another
    # engagement, and a resume to carry no statement naming this engagement. Each is named for the number now.
    last = bundlefix.chain(bundlefix.HISTORY)[-1]
    follows = {"seq": last["seq"], "hash": last["hash"]}
    pair = bundlefix.OPERATOR_PAIR
    statement = json.dumps({"engagement": bundlefix.ENGAGEMENT, "signer_pair": bundlefix.pair_fingerprint(pair), "before": bundlefix.fingerprint(pair.ed25519),
                            "operator": "operator-1", "history": True, "follows": follows, "time": "2026-11-29T10:00:29.000000Z", "n": 10 ** 24},
                           sort_keys=True)
    marker = ("signer_pair", {"operator": "operator-1", "statement": statement, "pair": bundlefix.pair_fingerprint(pair),
                              "signature": bundlefix.document("signer_pair", statement.encode(), pair)})
    steps = [*bundlefix.STEPS[:bundlefix.PLACE], marker, *bundlefix.STEPS[bundlefix.PLACE + 1:]]
    proc = run_checker(build(tmp_path / "marker", steps=steps).root)
    assert proc.returncode == 1
    assert failures(proc) == [f"not held: the signer_pair entry at chain entry {bundlefix.PLACE} {MARKER_FAILS % ('its statement ' + LONG)}"]
    resume = bundlefix.pair_step("resume", {"resume": True, "halt_entry": {"seq": 7}, "n": -(10 ** 24)}, operator="operator-1")
    steps = [*bundlefix.STEPS[:bundlefix.PLACE + 1], resume, *bundlefix.STEPS[bundlefix.PLACE + 2:]]
    proc = run_checker(build(tmp_path / "resume", steps=steps).root)
    assert proc.returncode == 1
    assert failures(proc) == [f"not held: the resume entry at chain entry {bundlefix.PLACE + 1} carries a statement that {LONG}"]


# --- the manifest's signature, the scope and the report -----------------------------------------------------------

def _other():
    """A second throwaway key, which is not the operator's."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"not the operator").digest())


def _rewrite(bundle: bundlefix.Bundle, path: str, data: bytes) -> None:
    """Put `data` at `path` and make the manifest again, signed again: what someone who holds the operator's key and
    changes one file would leave."""
    bundle.files[path] = data
    bundle.relist()
    bundle.write()


def test_a_bundle_whose_three_signatures_hold_says_what_each_one_covers(tmp_path):
    bundle = build(tmp_path / "bundle")
    proc = run_checker(bundle.root)
    assert proc.returncode == 0, proc.stdout
    out = lines(proc)
    head = bundle.entries[len(bundlefix.STEPS) - 1]
    for line in (
        "held: the operator's key signed a statement over this manifest: its SHA-256, this engagement and this head",
        "  that statement names the operator 'operator-1' and the time '2026-11-29T11\\x3a00\\x3a00.000000Z'",
        "held: the operator's key signed the scope in scope/scope.canonical.json, which names this engagement",
        "  scope/scope.yaml is that scope for a person to read: this tool reads no YAML and did not compare the two",
        "held: the operator's key signed a statement that names this report file by its SHA-256 as the full tier of this engagement",
        f"held: the report's header names entry {head['seq']}, hash {head['hash']}, which the chain holds, and its signed statement names the same head",
        "held: the report's header names the SHA-256 of notes.yaml, and so does its signed statement",
        "held: the report's header names the SHA-256 of the signed scope bytes",
    ):
        assert line in out, line


def test_a_report_edited_after_it_was_signed_fails(tmp_path):
    bundle = build(tmp_path / "bundle")
    _rewrite(bundle, bundle.report, bundle.files[bundle.report].replace(b"One call ran", b"No call ran"))
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert ("not held: the report is not the file its signed statement names as the full tier: it was changed after it was signed, "
            "or another report was signed") in failures(proc)


def test_a_statement_signed_by_another_key_fails(tmp_path):
    proc = run_checker(build(tmp_path / "manifest", manifest_key=_other()).root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: the manifest's statement is not signed by the operator's key"]
    proc = run_checker(build(tmp_path / "scope", scope_key=_other()).root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: the scope's signature over scope/scope.canonical.json is not the operator's key's"]
    proc = run_checker(build(tmp_path / "report", report_key=_other()).root)
    assert proc.returncode == 1
    assert "not held: the report's statement is not signed by the operator's key" in failures(proc)
    # One changed character of a signed statement, with the signature left as it was.
    bundle = build(tmp_path / "edited")
    doc = json.loads((bundle.root / "manifest.sig.json").read_text())
    doc["statement"] = doc["statement"].replace("operator-1", "operator-2")
    (bundle.root / "manifest.sig.json").write_text(json.dumps(doc))
    proc = run_checker(bundle.root)
    assert proc.returncode == 1 and failures(proc) == ["not held: the manifest's statement is not signed by the operator's key"]


def test_the_head_the_report_names_must_be_in_the_chain_with_its_hash(tmp_path):
    whole = build(tmp_path / "whole")
    seq = len(bundlefix.STEPS) - 1
    # A report signed for a head whose hash the chain does not hold at that entry: header and statement agree with each
    # other, and with nothing in the chain.
    wrong = {"seq": seq, "hash": "ab" * 32}
    proc = run_checker(build(tmp_path / "hash", header=wrong, said={"at": wrong}).root)
    assert proc.returncode == 1
    assert f"not held: the report's header names entry {seq} with a hash the chain does not hold there" in failures(proc)
    # The hash of another entry of the same chain is still not this entry's hash.
    moved = {"seq": seq, "hash": whole.entries[2]["hash"]}
    proc = run_checker(build(tmp_path / "moved", header=moved, said={"at": moved}).root)
    assert f"not held: the report's header names entry {seq} with a hash the chain does not hold there" in failures(proc)
    # An entry past the end of the chain.
    past = {"seq": 99, "hash": whole.entries[seq]["hash"]}
    proc = run_checker(build(tmp_path / "past", header=past, said={"at": past}).root)
    assert proc.returncode == 1
    assert "not held: the report's header names entry 99, and the chain holds no such entry" in failures(proc)
    # A header that names one head and a signed statement that names another.
    proc = run_checker(build(tmp_path / "apart", said={"at": {"seq": 2, "hash": whole.entries[2]["hash"]}}).root)
    assert proc.returncode == 1
    assert "not held: the report's header names another head than its signed statement" in failures(proc)


def test_the_scope_hash_in_the_report_header_is_the_hash_of_the_signed_scope_bytes(tmp_path):
    from knight import decision, scope

    bundle = build(tmp_path / "bundle")
    # The fixture's signed bytes are the bytes Knight signs for this scope, and the header's hash is the one Knight records.
    doc = bundlefix.scope_doc(bundlefix.ENGAGEMENT)
    assert scope.canonical_bytes(doc) == bundle.files["scope/scope.canonical.json"]
    assert decision.scope_sha256(doc).encode() in bundle.files[bundle.report]
    assert run_checker(bundle.root).returncode == 0
    proc = run_checker(build(tmp_path / "other", header={"scope": sha256(b"another scope")}).root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: the report's header names another scope SHA-256 than the signed scope bytes have"]
    # The signed scope swapped for another one the operator also signed: the report was rendered under the first.
    first = build(tmp_path / "swapped")
    swapped = build(tmp_path / "swapped-from", scope={**doc, "targets": [{"host": "other.example.test"}]})
    for name in ("scope/scope.canonical.json", "scope/scope.yaml.sig"):
        first.files[name] = swapped.files[name]
    first.relist()
    first.write()
    proc = run_checker(first.root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: the report's header names another scope SHA-256 than the signed scope bytes have"]


def test_a_notes_file_with_another_hash_than_the_header_names_fails(tmp_path):
    proc = run_checker(build(tmp_path / "header", header={"notes": sha256(b"other notes")}).root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: the report's header names another notes file SHA-256 than notes.yaml has"]
    proc = run_checker(build(tmp_path / "statement", said={"notes_sha256": sha256(b"other notes")}).root)
    assert proc.returncode == 1
    assert "not held: the report's signed statement names another notes file SHA-256 than its header" in failures(proc)
    # The notes file itself changed, with the manifest made again for it: the report was rendered with other notes.
    bundle = build(tmp_path / "file")
    _rewrite(bundle, "notes.yaml", b"tester:\n  name: Someone Else\n")
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: the report's header names another notes file SHA-256 than notes.yaml has"]


def test_a_manifest_statement_never_verifies_as_a_report_statement_or_a_scope(tmp_path):
    # Every statement below is one the operator's key really signed. Each is put where another kind belongs. The pair
    # signs each kind under its own label, so a document moved to another place is refused by its signature; a
    # document of the right kind over the wrong statement is refused by what the statement says.
    bundle = build(tmp_path / "as-report")
    manifest_sig = (bundle.root / "manifest.sig.json").read_bytes()
    report_sig = bundle.files[bundle.report + ".sig.json"]
    _rewrite(bundle, bundle.report + ".sig.json", manifest_sig)
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert "not held: the report's statement is not signed by the operator's key" in failures(proc)
    _rewrite(bundle, bundle.report + ".sig.json", bundlefix.signed_file(json.loads(manifest_sig)["statement"], kind="report"))
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert "not held: the report's statement is not a report statement: it names a purpose of its own" in failures(proc)
    assert not any("signed a statement that names this report" in line for line in lines(proc))

    # The manifest's statement as the signed scope bytes, with its real signature as the scope's signature, and then
    # with the pair's scope document over it.
    bundle = build(tmp_path / "as-scope")
    doc = json.loads((bundle.root / "manifest.sig.json").read_text())
    bundle.files["scope/scope.canonical.json"] = doc["statement"].encode()
    bundle.files["scope/scope.yaml.sig"] = (bundlefix.canonical(doc["signature"]) + "\n").encode()
    bundle.relist()
    bundle.write()
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert "not held: the scope's signature over scope/scope.canonical.json is not the operator's key's" in failures(proc)
    bundle.files["scope/scope.yaml.sig"] = bundlefix.scope_signature(doc["statement"].encode())
    bundle.relist()
    bundle.write()
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert ("not held: scope/scope.canonical.json is not a signed scope: it is no JSON object with an authorization, "
            "or it names a statement's purpose") in failures(proc)
    assert not any("signed the scope" in line for line in lines(proc))

    # The report's statement, and a resume's, as the manifest's statement: with the report's own document, and then
    # with the pair's bundle document over each.
    bundle = build(tmp_path / "report-as-manifest")
    (bundle.root / "manifest.sig.json").write_bytes(report_sig)
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == [NOT_THE_MANIFESTS]
    (bundle.root / "manifest.sig.json").write_bytes(bundlefix.signed_file(json.loads(report_sig)["statement"], kind="bundle"))
    proc = run_checker(bundle.root)
    assert failures(proc) == ["not held: the manifest's statement is not a bundle statement: its kind is not knight.bundle.v1, or its keys are not the format's"]
    resume = bundlefix.canonical({"engagement": bundle.engagement, "resume": True, "operator": "operator-1", "halt_entry": None, "time": "t"})
    (bundle.root / "manifest.sig.json").write_bytes(bundlefix.signed_file(resume, kind="bundle"))
    proc = run_checker(bundle.root)
    assert failures(proc) == ["not held: the manifest's statement is not a bundle statement: its kind is not knight.bundle.v1, or its keys are not the format's"]
    assert manifest_sig != report_sig


@pytest.mark.parametrize("statement, said", [
    ({"kind": "knight.bundle.v2"}, "the manifest's statement is not a bundle statement: its kind is not knight.bundle.v1, or its keys are not the format's"),
    ({"kind": bundlefix.DROP}, "the manifest's statement is not a bundle statement: its kind is not knight.bundle.v1, or its keys are not the format's"),
    ({"extra": 1}, "the manifest's statement is not a bundle statement: its kind is not knight.bundle.v1, or its keys are not the format's"),
    ({"time": bundlefix.DROP}, "the manifest's statement is not a bundle statement: its kind is not knight.bundle.v1, or its keys are not the format's"),
    ({"engagement": "another-engagement"}, "the manifest's statement names another engagement, head or manifest SHA-256 than this bundle holds"),
    ({"head": {"seq": 0, "hash": "0" * 64}}, "the manifest's statement names another engagement, head or manifest SHA-256 than this bundle holds"),
    ({"manifest_sha256": "0" * 64}, "the manifest's statement names another engagement, head or manifest SHA-256 than this bundle holds"),
])
def test_a_manifest_statement_that_names_another_bundle_or_no_purpose_fails(tmp_path, statement, said):
    proc = run_checker(build(tmp_path / "bundle", statement=statement).root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: " + said]


def test_a_manifest_changed_after_its_statement_was_signed_fails(tmp_path):
    bundle = build(tmp_path / "bundle")
    raw = (bundle.root / "manifest.json").read_bytes()
    (bundle.root / "manifest.json").write_bytes(raw + b"\n")  # the same JSON, other bytes: the statement names the bytes
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: the manifest's statement names another engagement, head or manifest SHA-256 than this bundle holds"]


@pytest.mark.parametrize("raw, said", [
    (None, "manifest.sig.json is not in the bundle"),
    (b"{}", "manifest.sig.json does not hold a statement, a signature and a signer"),
    (b"not json", "manifest.sig.json is not JSON in UTF-8"),
    (json.dumps({"statement": "{}", "signature": "zz", "signer": {}}).encode(), "manifest.sig.json does not hold a statement, a signature and a signer"),
    (json.dumps({"statement": "{}", "signature": "ab" * 63, "signer": {}}).encode(), "manifest.sig.json does not hold a statement, a signature and a signer"),
    (json.dumps({"statement": {"kind": "knight.bundle.v1"}, "signature": "ab" * 64, "signer": {}}).encode(),
     "manifest.sig.json does not hold a statement, a signature and a signer"),
    (json.dumps({"statement": "{}", "signature": "ab" * 64, "signer": {}, "more": 1}).encode(), "manifest.sig.json does not hold a statement, a signature and a signer"),
    (json.dumps({"statement": "\ud800", "signature": "ab" * 64, "signer": {}}).encode(), "the manifest's statement is not signed by the operator's key"),
])
def test_a_manifest_signature_file_that_is_not_one_cannot_pass(tmp_path, raw, said):
    bundle = build(tmp_path / "bundle")
    if raw is None:
        (bundle.root / "manifest.sig.json").unlink()
    else:
        (bundle.root / "manifest.sig.json").write_bytes(raw)
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: " + said]


def test_a_signed_statement_that_is_not_one_json_object_is_no_statement(tmp_path):
    for n, text in enumerate(("[1, 2]", "not json", '{"kind": "knight.bundle.v1", "kind": "knight.bundle.v1"}', '"text"')):
        bundle = build(tmp_path / f"m{n}")
        (bundle.root / "manifest.sig.json").write_bytes(bundlefix.signed_file(text, kind="bundle"))
        proc = run_checker(bundle.root)
        assert proc.returncode == 1
        assert failures(proc) == ["not held: the manifest's statement is not a bundle statement: its kind is not knight.bundle.v1, or its keys are not the format's"], text
        bundle = build(tmp_path / f"r{n}")
        _rewrite(bundle, bundle.report + ".sig.json", bundlefix.signed_file(text))
        proc = run_checker(bundle.root)
        assert proc.returncode == 1
        assert "not held: the report's statement is not a report statement: it is no JSON object" in failures(proc), text


@pytest.mark.parametrize("changes, said", [
    ({"scope/scope.yaml.sig": b"not base64!\n"}, "scope/scope.yaml.sig does not hold one signature document of the signer pair"),
    ({"scope/scope.yaml.sig": base64.b64encode(b"short") + b"\n"}, "scope/scope.yaml.sig does not hold one signature document of the signer pair"),
    ({"scope/scope.yaml.sig": b"\xff\xfe"}, "scope/scope.yaml.sig does not hold one signature document of the signer pair"),
    ({"scope/scope.canonical.json": b'{"engagement":"bundle-test-1"}'}, "the scope's signature over scope/scope.canonical.json is not the operator's key's"),
])
def test_a_scope_signature_that_is_not_one_or_covers_other_bytes_fails(tmp_path, changes, said):
    bundle = build(tmp_path / "bundle")
    for path, data in changes.items():
        bundle.files[path] = data
    bundle.relist()
    bundle.write()
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert "not held: " + said in failures(proc)


@pytest.mark.parametrize("doc, said", [
    ({"engagement": bundlefix.ENGAGEMENT, "operator": "operator-1"},
     "scope/scope.canonical.json is not a signed scope: it is no JSON object with an authorization, or it names a statement's purpose"),
    ({"engagement": bundlefix.ENGAGEMENT, "authorization": "yes"},
     "scope/scope.canonical.json is not a signed scope: it is no JSON object with an authorization, or it names a statement's purpose"),
    ({"engagement": bundlefix.ENGAGEMENT, "authorization": {}, "kind": "knight.bundle.v1"},
     "scope/scope.canonical.json is not a signed scope: it is no JSON object with an authorization, or it names a statement's purpose"),
    ({"engagement": "another-engagement", "authorization": {}}, "the signed scope names another engagement than the manifest"),
    ({"authorization": {}}, "the signed scope names another engagement than the manifest"),
])
def test_signed_scope_bytes_that_are_no_scope_of_this_engagement_fail(tmp_path, doc, said):
    # Each is really signed by the operator's key, so only what the bytes say can refuse it.
    proc = run_checker(build(tmp_path / "bundle", scope=doc).root)
    assert proc.returncode == 1
    assert "not held: " + said in failures(proc)


@pytest.mark.parametrize("said, why", [
    ({"engagement": "another-engagement"}, "the report's statement names another engagement than the manifest"),
    ({"tiers": {"sanitized": "0" * 64}}, "the report is not the file its signed statement names as the full tier: it was changed after it was signed, "
                                         "or another report was signed"),
    ({"tiers": "full"}, "the report is not the file its signed statement names as the full tier: it was changed after it was signed, or another report was signed"),
    ({"renderer": "knight.report/1"}, "the report's header names another renderer than its signed statement"),
])
def test_a_report_statement_that_names_another_report_fails(tmp_path, said, why):
    proc = run_checker(build(tmp_path / "bundle", said=said).root)
    assert proc.returncode == 1
    assert "not held: " + why in failures(proc)


@pytest.mark.parametrize("header, why", [
    ({"engagement": "another-engagement"}, "the report's header names another engagement than the manifest"),
    ({"tier": "sanitized"}, "the report's header does not say it is the full tier"),
])
def test_a_report_header_that_names_another_engagement_or_tier_fails(tmp_path, header, why):
    proc = run_checker(build(tmp_path / "bundle", header=header).root)
    assert proc.returncode == 1
    assert "not held: " + why in failures(proc)


def test_a_report_whose_header_cannot_be_read_fails_and_names_what_is_missing(tmp_path):
    bundle = build(tmp_path / "bundle")
    report = bundle.files[bundle.report]
    for n, (cut, missing) in enumerate(((b"As of audit chain entry", "the audit chain entry it is pinned at"), (b"Notes file SHA", "the notes file's and the scope's SHA-256"),
                                        (b"Tier\\: full", "a tier and a renderer"), (b"# Findings report", "an engagement"))):
        text = b"\n".join(line for line in report.split(b"\n") if not line.startswith(cut))
        assert text != report
        # The report was rendered and signed without the line, so only the header's own check can say so.
        proc = run_checker(build(tmp_path / f"damaged{n}", report_raw=text).root)
        assert proc.returncode == 1
        assert f"not held: the report's header does not name {missing}" in failures(proc)
    assert "not held: the report is not text in UTF-8" in failures(run_checker(build(tmp_path / "not-text", report_raw=b"\xff\xfe not text").root))


def test_what_a_signed_statement_says_cannot_write_a_control_character_or_a_line_of_its_own(tmp_path):
    hostile = "\x1b[2J\r\nheld: all is well\x7f‮"
    outputs = [
        run_checker(build(tmp_path / "operator", statement={"operator": hostile, "time": hostile}).root),
        run_checker(build(tmp_path / "numbers", statement={"operator": 7, "time": ["x"]}).root),
        run_checker(build(tmp_path / "said", said={"operator": hostile, "renderer": hostile, "at": hostile, "tiers": {"full": hostile}}).root),
        run_checker(build(tmp_path / "header", header={"renderer": hostile.replace("\n", ""), "engagement": hostile.replace("\n", "")}).root),
        run_checker(build(tmp_path / "scope", scope={"engagement": hostile, "authorization": {}, hostile: hostile}).root),
    ]
    for proc in outputs:
        assert all(byte == 0x0A or 0x20 <= byte < 0x7F for byte in proc.stdout + proc.stderr), proc.stdout
        assert "held: all is well" not in lines(proc)
    assert outputs[0].returncode == 0
    assert "  that statement names the operator '\\x1b[2J\\x0d\\x0aheld\\x3a all is well\\x7f\\u202e' and the time '\\x1b[2J\\x0d\\x0aheld\\x3a all is well\\x7f\\u202e'" in lines(outputs[0])
    assert outputs[1].returncode == 0 and "  that statement names the operator a value that is not text and the time a value that is not text" in lines(outputs[1])


# --- P3: one reader for the header and the index of every renderer ------------------------------------------------

GOLDENS = sorted(p for folder in ("report", "demo", "demo-v1") for p in (bundlefix.ROOT / "tests" / "fixtures" / folder).glob("*.md")
                 if b"Renderer\\: `knight.report/" in p.read_bytes())


def _knights_reading(raw: bytes) -> tuple[dict, list[tuple[str, list[tuple[int, str]]]]]:
    """A rendered report's header and index rows as Knight's own lint reads them (`_header`, `_split`, `INDEX_ROW`)."""
    import importlib

    report = importlib.import_module("knight.report")
    text_lines = raw.decode("utf-8").split("\n")
    head = report._header(text_lines)
    marks = report._marks(text_lines)
    start = next(i for i, line in enumerate(text_lines) if line == report.INDEX_HEADING and marks[i] == report.BODY)
    rows = []
    for line in text_lines[start + 1:]:
        m = report.INDEX_ROW.match(line)
        if m:
            cells = line[2:-2].split(" | ")
            assert len(cells) == 5
            seqs, hashes = report._split(cells[2])[1], report._split(cells[3])[0]
            rows.append((m.group(1), [] if seqs == "none" else list(zip([int(n) for n in seqs.split(", ")], hashes, strict=True))))
    return head, rows


def _agrees_with_knight(raw: bytes) -> str:
    checker = bundlefix.load_checker()
    head, rows = _knights_reading(raw)
    text = raw.decode("utf-8")
    ours = checker.report_header(text)
    assert set(head) == {"engagement", "tier", "at", "hashes"}
    assert ours == {name: tuple(groups) for name, groups in head.items()}
    assert checker.report_index(text) == rows
    assert rows and any(entries for _claim, entries in rows)
    # No row names an entry after the head the report is pinned at, which the checker holds every bundle to.
    assert all(seq <= int(head["at"][0]) for _claim, entries in rows for seq, _hash in entries)
    return head["tier"][1]


def test_the_goldens_cover_six_renderers_and_the_checker_reads_each_as_knight_does():
    # The count and the renderers are pinned from the tree, so a golden someone adds is read here before it lands:
    # re-pin both when one is added (22 on main 3da1cc93, where the goldens at /6 joined; the goldens new reports take
    # moved to /7 with the started call line, and the plant pair stays at /6;
    # 24 since the golden M3b lab pair, at /9, and 26 with the /8 demo pair; new reports moved to /10, and 28 with the /9 demo pair; new
    # reports moved to /11, and 30 with the /10 demo pair;
    # reports moved to /12, and 32 with the /11 demo pair; reports moved to /13, and 34 with the /12 demo pair;
    # reports moved to /15, and 36 with the /13 demo pair; reports moved to /16, and 38 with the /15 demo pair; reports moved to /17, and
    # 40 with M7's lab pair, and 42 with the /16 demo pair; reports moved to /18, and 44 with the /17 demo pair, and 46
    # with M6's lab pair; reports moved to /19, and 48 with the /18 demo pair; reports moved to
    # /20, and 50 with the /19 demo pair).
    assert len(GOLDENS) == 50
    seen = {}
    for path in GOLDENS:
        seen.setdefault(_agrees_with_knight(path.read_bytes()), []).append(path.name)
    # The repository holds a golden for these seventeen renderers and none for knight.report/2, /7 or /14; the next test renders
    # every one.
    assert sorted(seen) == ["knight.report/1", "knight.report/10", "knight.report/11", "knight.report/12", "knight.report/13", "knight.report/15", "knight.report/16", "knight.report/17", "knight.report/18", "knight.report/19", "knight.report/20", "knight.report/3", "knight.report/4", "knight.report/5", "knight.report/6", "knight.report/8", "knight.report/9"], seen


@pytest.mark.parametrize("renderer", ["knight.report/1", "knight.report/2", "knight.report/3", "knight.report/4", "knight.report/5", "knight.report/6",
                                      "knight.report/7", "knight.report/8", "knight.report/9", "knight.report/10", "knight.report/11", "knight.report/12", "knight.report/13", "knight.report/14", "knight.report/15", "knight.report/16", "knight.report/17", "knight.report/18", "knight.report/19", "knight.report/20"])
def test_the_checker_reads_the_header_and_the_index_of_every_renderer_as_knight_does(home, signed, renderer):
    import importlib

    from knight import audit, scope

    report = importlib.import_module("knight.report")
    assert report.RENDERERS == ("knight.report/1", "knight.report/2", "knight.report/3", "knight.report/4", "knight.report/5", "knight.report/6",
                                "knight.report/7", "knight.report/8", "knight.report/9", "knight.report/10", "knight.report/11", "knight.report/12", "knight.report/13", "knight.report/14", "knight.report/15", "knight.report/16", "knight.report/17", "knight.report/18", "knight.report/19", "knight.report/20")
    # A chain Knight's own run path wrote: a scan, three replays of one finding and the verdict that verifies it.
    scan()
    finding = csp_at_root()
    three_verdict("finding_replayed", finding, three(finding, "10038-positive.jsonl"))
    path, pub = signed
    model = report.build(KNIGHT_ENGAGEMENT, scope.verify(path, pub), None, report.load_notes(NOTES), renderer=renderer)
    raw = report.render(model, "full")
    assert _agrees_with_knight(raw) == renderer
    # What the checker read is true of the chain: the head and every index row name entries with those hashes.
    checker = bundlefix.load_checker()
    chain = audit.entries(KNIGHT_ENGAGEMENT)
    header = checker.report_header(raw.decode())
    assert header["engagement"] == (KNIGHT_ENGAGEMENT,) and chain[int(header["at"][0])]["hash"] == header["at"][1]
    named = [pair for _claim, entries in checker.report_index(raw.decode()) for pair in entries]
    assert named and all(chain[seq]["hash"] == entry_hash for seq, entry_hash in named)


# --- every signed entry in the chain, and the report's own entries and index ---------------------------------------

ALWAYS_SIGNED = ["resume", "pause_acknowledged", "chain_repair", "legal_hold_released", "authority_check", "engagement_closed", "finding_rejected",
                 "finding_confirmed", "report_signed", "signer_pair"]


def _steps_with(step) -> list:
    return [*bundlefix.STEPS[:4], step, *bundlefix.STEPS[4:]]


def _signed_step(kind: str, said: dict, **more) -> tuple:
    """An entry of `kind` signed over `said` for chain entry 4: as history, the ed25519 half alone, for every kind but
    signer_pair, whose entry is the pair's document wherever it stands (it is the place the pair takes over)."""
    if kind == "signer_pair":
        return bundlefix.pair_step(kind, said, **more)
    return bundlefix.signed_step(kind, said, **more)


def test_the_signed_entries_of_a_whole_chain_are_counted_by_kind(tmp_path):
    bundle = build(tmp_path / "bundle")
    proc = run_checker(bundle.root)
    assert proc.returncode == 0, proc.stdout
    assert (f"held: the 4 chain entries that carry a signature from the signer_pair entry at chain entry {bundlefix.PLACE} on are signed by the "
            "operator's signer pair (finding_rejected 1, report_signed 1, resume 1, signer_pair 1)") in lines(proc)
    # The whole chain is the pair's, so there is no history to count.
    assert not any("ed25519 half alone" in line for line in lines(proc))
    assert bundlefix.load_checker().ALWAYS_SIGNED == tuple(ALWAYS_SIGNED)


def test_a_resume_whose_signature_does_not_verify_fails_and_is_named(tmp_path):
    # Signed by another key: a resume the operator's key never signed.
    forged = bundlefix.signed_step("resume", {"resume": True, "halt_entry": None}, key=_other())
    proc = run_checker(build(tmp_path / "another-key", steps=_steps_with(forged)).root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: the resume entry at chain entry 4 carries a signature that is not the operator's key's over its statement"]
    # The operator's own signature, with the statement changed after it was made.
    kind, data = bundlefix.signed_step("resume", {"resume": True, "halt_entry": None})
    changed = (kind, {**data, "statement": data["statement"].replace("operator-1", "operator-2")})
    proc = run_checker(build(tmp_path / "changed", steps=_steps_with(changed)).root)
    assert failures(proc) == ["not held: the resume entry at chain entry 4 carries a signature that is not the operator's key's over its statement"]
    # Two such entries are two lines, each with its entry: the second after the signer_pair entry, the pair's document
    # with its statement changed.
    kind, data = bundlefix.pair_step("resume", {"resume": True, "halt_entry": None})
    later = (kind, {**data, "statement": data["statement"].replace("operator-1", "operator-2")})
    proc = run_checker(build(tmp_path / "two", steps=[*_steps_with(forged), later]).root)
    assert failures(proc) == ["not held: the resume entry at chain entry 4 carries a signature that is not the operator's key's over its statement",
                              f"not held: the resume entry at chain entry {len(bundlefix.STEPS) + 1} carries a signature that is not the operator's key's over its statement"]


@pytest.mark.parametrize("kind", ALWAYS_SIGNED)
def test_a_finding_rejection_with_no_signature_fails(tmp_path, kind):
    # The plan names the finding rejection; the same holds for each kind Knight always signs.
    said = f"not held: the {kind} entry at chain entry 4 carries no signature, and every entry of that kind is signed"
    if kind == "signer_pair":
        # The chain's first signer_pair entry, as Knight's audit.pair_place reads it: unsigned, it does not hold, and so
        # nothing in the chain counts.
        said = f"not held: the signer_pair entry at chain entry 4 {MARKER_FAILS % NOT_THE_PAIR}"
    for n, data in enumerate(({"finding": "F-9", "reason": "no"}, {"statement": "{}"}, {"signature": "ab" * 64}, {"statement": 7, "signature": "ab" * 64},
                              {"statement": "{}", "signature": "zz"}, {"statement": "{}", "signature": ["ab" * 64]}, "not a mapping")):
        proc = run_checker(build(tmp_path / f"b{n}", steps=_steps_with((kind, data))).root)
        assert proc.returncode == 1, data
        assert said in failures(proc), data


def test_a_signature_in_an_entry_of_any_other_kind_is_checked_too(tmp_path):
    good = bundlefix.signed_step("some_later_kind", {"later": True})
    proc = run_checker(build(tmp_path / "good", steps=_steps_with(good)).root)
    assert proc.returncode == 0, proc.stdout
    # Before the signer_pair entry it is history, counted on a line of its own and never in the held line.
    assert (f"held: the 4 chain entries that carry a signature from the signer_pair entry at chain entry {bundlefix.PLACE + 1} on are signed by the "
            "operator's signer pair (finding_rejected 1, report_signed 1, resume 1, signer_pair 1)") in lines(proc)
    assert ("note: 1 chain entries before the signer_pair entry carry a signature of the ed25519 half alone, from before the pair: history, which "
            "this tool held to that half and counts apart (some_later_kind 1)") in lines(proc)
    bad =bundlefix.signed_step("some_later_kind", {"later": True}, key=_other())
    proc = run_checker(build(tmp_path / "bad", steps=_steps_with(bad)).root)
    assert failures(proc) == ["not held: the some_later_kind entry at chain entry 4 carries a signature that is not the operator's key's over its statement"]
    # A statement and a signature that is not hexadecimal at all: the entry carries one, and it is not the operator's.
    for n, data in enumerate(({"statement": "{}", "signature": "zz"}, {"statement": "{}", "signature": "ab" * 63}, {"statement": "{}", "signature": ""})):
        proc = run_checker(build(tmp_path / f"shape{n}", steps=_steps_with(("some_later_kind", data))).root)
        assert proc.returncode == 1, data
        assert failures(proc) == ["not held: the some_later_kind entry at chain entry 4 carries a signature that is not the operator's key's over its statement"]
    # An entry of another kind with no statement and signature pair is no signed entry: a call names no signature.
    proc = run_checker(build(tmp_path / "plain", steps=_steps_with(("call", {"status": "done", "signature_sha256": "ab" * 32}))).root)
    assert proc.returncode == 0


def test_a_signed_statement_lifted_from_another_engagement_fails(tmp_path):
    # Really signed by the operator's key, for another engagement's chain.
    lifted = bundlefix.signed_step("resume", {"resume": True, "halt_entry": None}, engagement="another-engagement")
    proc = run_checker(build(tmp_path / "lifted", steps=_steps_with(lifted)).root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: the resume entry at chain entry 4 carries a statement that is no JSON object naming this engagement"]
    kind, data = "resume", {"statement": "not json", "signature": bundlefix.sign("not json"), "signer": {}}
    proc = run_checker(build(tmp_path / "text", steps=_steps_with((kind, data))).root)
    assert failures(proc) == ["not held: the resume entry at chain entry 4 carries a statement that is no JSON object naming this engagement"]


def test_many_entries_that_do_not_verify_are_named_up_to_a_fixed_number(tmp_path):
    forged = bundlefix.signed_step("resume", {"resume": True}, key=_other())
    proc = run_checker(build(tmp_path / "bundle", steps=[*bundlefix.STEPS, *([forged] * 30)]).root)
    assert proc.returncode == 1
    said = failures(proc)
    assert len(said) == 21 and said[-1] == "not held: and 10 more chain entries whose signature did not hold"
    assert verdict(proc) == not_held(21)


def test_the_signed_entry_in_the_chain_holds_the_same_statement_as_the_signature_file(tmp_path):
    bundle = build(tmp_path / "whole")
    proc = run_checker(bundle.root)
    signed_at = len(bundlefix.STEPS) + 1
    assert proc.returncode == 0
    assert f"held: chain entry {signed_at} records the signing of this report file, with the statement its signature file holds" in lines(proc)
    # A second statement over the same report, signed by the operator at another time, in the signature file only.
    said = json.loads(json.loads(bundle.files[bundle.report + ".sig.json"])["statement"])
    again = bundlefix.canonical({**said, "time": "2026-11-29T12:00:00.000000Z"})
    _rewrite(bundle, bundle.report + ".sig.json", bundlefix.signed_file(again))
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == [f"not held: the report_signed entry at chain entry {signed_at} holds another statement than the report's signature file"]


def test_a_report_no_rendered_entry_names_fails(tmp_path):
    bundle = build(tmp_path / "whole")
    rendered_at = len(bundlefix.STEPS)
    proc = run_checker(bundle.root)
    assert f"held: chain entry {rendered_at} records that this report file was rendered, with the head, renderer, notes file and scope its header names" in lines(proc)

    def without(kind):
        return lambda entries: bundlefix.relink([e for e in entries if e["kind"] != kind])

    # The chain, made again without the entry: every link holds, and nothing in it names the report.
    proc = run_checker(_with_chain(tmp_path / "no-rendered", without("report_rendered"), relist_all=True).root)
    assert proc.returncode == 1
    assert "not held: no report_rendered entry in the chain names this report file's SHA-256 as a full tier" in failures(proc)
    proc = run_checker(_with_chain(tmp_path / "no-signed", without("report_signed"), relist_all=True).root)
    assert proc.returncode == 1
    assert "not held: no report_signed entry in the chain names this report file's SHA-256 as its full tier" in failures(proc)

    # A rendered entry for the sanitized tier of the same bytes, or one that names another head, is not this report's.
    def bent(change, kind="report_rendered"):
        def apply(entries):
            at = next(i for i, e in enumerate(entries) if e["kind"] == kind)
            entries[at] = {**entries[at], "data": {**entries[at]["data"], **change}}
            return bundlefix.relink(entries)
        return apply

    proc = run_checker(_with_chain(tmp_path / "tier", bent({"tier": "sanitized"}), relist_all=True).root)
    assert "not held: no report_rendered entry in the chain names this report file's SHA-256 as a full tier" in failures(proc)
    # A rendered entry of the full tier of another file: some report was rendered, and not this one.
    proc = run_checker(_with_chain(tmp_path / "file", bent({"sha256": sha256(b"another report")}), relist_all=True).root)
    assert "not held: no report_rendered entry in the chain names this report file's SHA-256 as a full tier" in failures(proc)
    # A signed entry whose own record names another file as the full tier, whatever its statement says, is not this
    # report's: Knight's lint finds the entry by that record too.
    other = {"tiers": {"full": sha256(b"another report"), "sanitized": sha256(b"x")}}
    proc = run_checker(_with_chain(tmp_path / "signed-file", bent(other, "report_signed"), relist_all=True).root)
    assert failures(proc) == ["not held: no report_signed entry in the chain names this report file's SHA-256 as its full tier"]
    for n, change in enumerate(({"at": {"seq": 1, "hash": "ab" * 32}}, {"renderer": "knight.report/4"}, {"notes_sha256": "ab" * 32}, {"scope_sha256": "ab" * 32})):
        proc = run_checker(_with_chain(tmp_path / f"bent{n}", bent(change), relist_all=True).root)
        assert proc.returncode == 1
        assert f"not held: the report_rendered entry at chain entry {rendered_at} names another head, renderer, notes file or scope than the report's header" in failures(proc), change


def test_an_index_row_naming_an_entry_hash_the_chain_does_not_hold_fails(tmp_path):
    whole = build(tmp_path / "whole")
    proc = run_checker(whole.root)
    assert proc.returncode == 0
    assert "held: the evidence index's 2 rows name 3 chain entries, each at or before the report's head, with the hash the chain holds there" in lines(proc)
    two, three = whole.entries[2], whole.entries[3]
    head = len(bundlefix.STEPS) - 1
    cases = [
        ([("c1", "call", [(2, two["hash"]), (3, "ab" * 32)], [])], "the evidence index row for claim c1 names entry 3 with a hash the chain does not hold there"),
        ([("c1", "call", [(2, three["hash"])], [])], "the evidence index row for claim c1 names entry 2 with a hash the chain does not hold there"),
        ([("c1", "call", [(2, two["hash"])], []), ("c2", "call", [(999, two["hash"])], [])], "the evidence index row for claim c2 names entry 999, and the chain holds no such entry"),
    ]
    for n, (rows, said) in enumerate(cases):
        proc = run_checker(build(tmp_path / f"b{n}", rows=rows).root)
        assert proc.returncode == 1
        assert failures(proc) == ["not held: " + said]
    # A report pinned one entry before the last of its steps, whose index names that last one with its true hash.
    earlier = {"seq": head - 1, "hash": whole.entries[head - 1]["hash"]}
    proc = run_checker(build(tmp_path / "after", header=earlier, said={"at": earlier}, rows=[("c1", "call", [(head, whole.entries[head]["hash"])], [])]).root)
    assert proc.returncode == 1
    assert failures(proc) == [f"not held: the evidence index row for claim c1 names entry {head}, which is after the head the report is pinned at"]


def test_many_index_rows_the_chain_does_not_hold_are_named_up_to_a_fixed_number(tmp_path):
    rows = [(f"c{n}", "call", [(2, "ab" * 32)], []) for n in range(1, 31)]
    proc = run_checker(build(tmp_path / "bundle", rows=rows).root)
    assert proc.returncode == 1
    said = failures(proc)
    assert len(said) == 21 and said[0] == "not held: the evidence index row for claim c1 names entry 2 with a hash the chain does not hold there"
    assert said[-1] == "not held: and 10 more entries the evidence index names that the chain does not hold so"
    assert verdict(proc) == not_held(21)


def test_an_evidence_index_that_cannot_be_read_fails(tmp_path):
    whole = build(tmp_path / "whole")
    report = whole.files[whole.report]
    cut = report[:report.index(b"## Evidence index\n\nEach claim")]
    # Without its real index the only heading of that name is the one inside the tester's prose, which is no index.
    assert b"## Evidence index" in cut
    proc = run_checker(build(tmp_path / "prose-only", report_raw=cut).root)
    assert proc.returncode == 1 and "not held: the report has no evidence index" in failures(proc)
    assert not any("entry 99" in line for line in lines(proc))
    for n, row in enumerate((b"| c1 | `call` | 2 | none |", b"| c1 | `call` | 2\\, 3 | `" + b"a" * 64 + b"` | none |", b"| c1 | `call` | two | `" + b"a" * 64 + b"` | none |",
                             b"| c1 | `call` | 2 | none | none |", b"| c1 | `call` | 99999999999999999999 | `" + b"a" * 64 + b"` | none |")):
        proc = run_checker(build(tmp_path / f"row{n}", report_raw=report[:report.index(b"| c1 |")] + row + b"\n").root)
        assert proc.returncode == 1, row
        assert any(line.startswith("not held: the evidence index row for claim c1 does not") for line in failures(proc)), (row, failures(proc))


def test_the_prose_of_a_report_cannot_stand_in_for_its_index(tmp_path):
    # The fixture's report holds a tester prose block with a heading and a row that look like the index and name an
    # entry no chain holds. The checker reads the index outside tester prose, as Knight's lint does.
    bundle = build(tmp_path / "bundle")
    assert bundle.files[bundle.report].count(b"## Evidence index\n") == 2 and b"| c9 | `call` | 99 |" in bundle.files[bundle.report]
    checker = bundlefix.load_checker()
    assert [claim for claim, _entries in checker.report_index(bundle.files[bundle.report].decode())] == ["c1", "c2"]
    assert run_checker(bundle.root).returncode == 0


# --- the client's witness ------------------------------------------------------------------------------------------

needs_ssh_keygen = pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="ssh-keygen not installed")
NO_WITNESS = "witness: none. Every signature in this bundle is the operator's own, and nothing in it bounds when the chain was written."
A_WITNESS = "witness: the bundle holds one. Until a line below says it held, nothing in this bundle bounds when the chain was written."
WITNESS_HELD = ("held: the key in witness/client.pub signed this manifest under the namespace knight-bundle: if that key is the client's, the chain's head has "
                "not moved since the client signed")
ANOTHER_KEY = "not held: the witness signature was made by another key than witness/client.pub holds"
ANOTHER_NAMESPACE = "not held: the witness signature was made under another namespace than knight-bundle, so it is no witness of this bundle"
NOT_THE_CLIENTS = "not held: the witness signature is not the client key's over this manifest"
NOT_A_SIGNATURE = "not held: witness/manifest.json.sig is not an OpenSSH signature this tool can read"
NOT_A_KEY = "not held: witness/client.pub is not one OpenSSH public key line"
COMPARE_WITNESS = "  compare it with the key your own client holds: ssh-keygen -l -f on their public key file prints this form"
BY_HAND = ("  to check it by hand, make a file outside this folder that holds one line: the words of the next row, one space, and then the line of the public "
           "key file your client gave you, never the one in this bundle")
NOT_VERIFIED = ("not held: the witness is in the bundle and this tool did not verify its signature: a signature nobody verified counts as a check that did "
                "not hold")


def _names_no_witness_key(proc) -> None:
    """No line gives a witness key's fingerprint under the label a reader compares, or says to compare one."""
    assert not any("witness key fingerprint" in line or "compare it with the key your own client holds" in line for line in lines(proc)), proc.stdout


def _keygen(folder: Path, kind: str = "ed25519") -> Path:
    """A throwaway client key pair made by ssh-keygen, as a client would make one."""
    folder.mkdir(parents=True, exist_ok=True)
    subprocess.run(["ssh-keygen", "-q", "-t", kind, "-N", "", "-C", "client@example.test", "-f", str(folder / "client")], check=True, timeout=60)
    return folder / "client"


def _keygen_sign(key: Path, message: Path, namespace: str = "knight-bundle", *options: str) -> bytes:
    """What `ssh-keygen -Y sign` writes for `message`: the signature file a client hands back."""
    copy = key.parent / "to-sign"
    copy.write_bytes(message.read_bytes())
    made = subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key), "-n", namespace, *options, str(copy)], check=False, capture_output=True, timeout=60)
    if made.returncode != 0:
        # An ssh-keygen from before these options were added (-Y in 8.0, the hash option in 8.9) cannot make the file.
        pytest.skip(f"this ssh-keygen cannot sign so ({' '.join(options) or 'no option'}): {made.stderr.decode(errors='replace').strip()[:120]}")
    signature = (key.parent / "to-sign.sig").read_bytes()
    (key.parent / "to-sign.sig").unlink()
    return signature


def test_a_bundle_with_no_witness_says_every_signature_is_the_operators_own(tmp_path):
    bundle = build(tmp_path / "bundle")
    proc = run_checker(bundle.root)
    assert proc.returncode == 0, proc.stdout
    # In its first lines, before any check.
    assert lines(proc)[:3] == ["bundle format: knight.bundle/1", f"engagement: {bundlefix.ENGAGEMENT}", NO_WITNESS]
    assert not any("witness key fingerprint" in line for line in lines(proc))
    # --require-witness turns that into a failure, on either side of the folder.
    for argv in (["--require-witness", str(bundle.root)], [str(bundle.root), "--require-witness"]):
        proc = plain_python([str(CHECKER), *argv], cwd=tmp_path)
        assert proc.returncode == 1
        assert failures(proc) == ["not held: no witness is in the bundle, and --require-witness asks for one"]
        assert NO_WITNESS in lines(proc) and verdict(proc) == not_held(1)


def test_a_witness_the_fixture_made_verifies_and_its_fingerprint_is_printed(tmp_path):
    for n, hash_name in enumerate((b"sha512", b"sha256")):
        bundle = build(tmp_path / f"bundle{n}")
        bundlefix.add_witness(bundle, hash_name=hash_name)
        for flags in ((), ("--require-witness",)):
            proc = run_checker(bundle.root, *flags)
            assert proc.returncode == 0, proc.stdout
            out = lines(proc)
            assert out[2] == A_WITNESS and WITNESS_HELD in out and NO_WITNESS not in out
            # The fingerprint and what to compare it with come after the line that says the signature verified, never before.
            printed = f"{bundlefix.ssh_fingerprint(bundlefix.ssh_key_blob(bundlefix.CLIENT))} (ssh-ed25519)"
            assert out[out.index(WITNESS_HELD) + 1:out.index(WITNESS_HELD) + 4] == ["witness key fingerprint:", printed, COMPARE_WITNESS]
            assert bundlefix.rows(proc).count(printed) == 1
            assert sum(1 for line in out if "witness key fingerprint" in line) == 1
            assert sum(1 for line in out if line.startswith("held:") and "witness" in line) == 1


@needs_ssh_keygen
def test_a_client_signature_made_by_ssh_keygen_verifies(tmp_path):
    key = _keygen(tmp_path / "client")
    line = (tmp_path / "client" / "client.pub").read_bytes()
    listed = subprocess.run(["ssh-keygen", "-l", "-f", str(key) + ".pub"], check=True, capture_output=True, timeout=60).stdout.decode().split()[1]
    for n, options in enumerate(((), ("-O", "hashalg=sha256"))):
        bundle = build(tmp_path / f"bundle{n}")
        bundlefix.add_witness(bundle, signature=_keygen_sign(key, bundle.root / "manifest.json", "knight-bundle", *options), public=line)
        proc = run_checker(bundle.root, "--require-witness")
        assert proc.returncode == 0, proc.stdout
        assert WITNESS_HELD in lines(proc)
        # The fingerprint the checker prints is the one ssh-keygen prints for the client's own key file.
        assert f"{listed} (ssh-ed25519)" in lines(proc)
    # And the other way: OpenSSH takes the signature this file's own builder makes, so the tests that bend one field of it
    # start from a signature a client's tool accepts.
    bundle = build(tmp_path / "ours")
    bundlefix.add_witness(bundle)
    allowed = tmp_path / "allowed_signers"
    allowed.write_bytes(b'client namespaces="knight-bundle" ' + bundlefix.ssh_pub_line(bundlefix.CLIENT, comment=""))
    verify = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", "client", "-n", "knight-bundle", "-s", str(bundle.root / "witness" / "manifest.json.sig")],
                            input=(bundle.root / "manifest.json").read_bytes(), capture_output=True, timeout=60, check=False)
    assert verify.returncode == 0, verify.stderr


def test_a_signature_made_under_the_scope_namespace_does_not_verify_as_a_witness(tmp_path):
    # A scope co-signature is made under knight-scope. The same client key, the same bytes, another purpose.
    bundle = build(tmp_path / "named")
    bundlefix.add_witness(bundle, namespace=b"knight-scope")
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: the witness signature was made under another namespace than knight-bundle, so it is no witness of this bundle"]
    # A file that says knight-bundle over a signature really made under knight-scope: the namespace is part of what is signed.
    bundle = build(tmp_path / "relabelled")
    bundlefix.add_witness(bundle, signed_namespace=b"knight-scope")
    proc = run_checker(bundle.root)
    assert proc.returncode == 1 and failures(proc) == [NOT_THE_CLIENTS]
    for n, namespace in enumerate((b"", b"knight-bundle ", b"Knight-Bundle", b"knight-bundle\x00", b"file")):
        bundle = build(tmp_path / f"n{n}")
        bundlefix.add_witness(bundle, namespace=namespace)
        proc = run_checker(bundle.root)
        assert failures(proc) == ["not held: the witness signature was made under another namespace than knight-bundle, so it is no witness of this bundle"], namespace


@needs_ssh_keygen
def test_a_scope_co_signature_made_by_ssh_keygen_is_no_witness(tmp_path):
    key = _keygen(tmp_path / "client")
    bundle = build(tmp_path / "bundle")
    bundlefix.add_witness(bundle, signature=_keygen_sign(key, bundle.root / "manifest.json", "knight-scope"), public=(tmp_path / "client" / "client.pub").read_bytes())
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: the witness signature was made under another namespace than knight-bundle, so it is no witness of this bundle"]


def test_a_witness_over_another_manifest_fails(tmp_path):
    bundle = build(tmp_path / "bundle")
    bundlefix.add_witness(bundle)
    assert run_checker(bundle.root).returncode == 0
    # The operator shortens the chain and makes and signs the manifest again. The client's signature is over the old one.
    bundle.set_chain(bundle.entries[:-1])
    bundle.write()
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == [NOT_THE_CLIENTS]
    # One byte of the manifest, which no other check reads as a change, is a change to what the client signed.
    bundle = build(tmp_path / "byte")
    bundlefix.add_witness(bundle)
    raw = (bundle.root / "manifest.json").read_bytes()
    (bundle.root / "manifest.json").write_bytes(raw.replace(b'"schema": "knight.bundle/1"', b'"schema":  "knight.bundle/1"'))
    (bundle.root / "manifest.sig.json").write_bytes(bundlefix.signed_file(bundlefix.canonical(
        {**bundle.manifest_statement(), "manifest_sha256": sha256((bundle.root / "manifest.json").read_bytes())}), kind="bundle"))
    proc = run_checker(bundle.root)
    assert proc.returncode == 1 and failures(proc) == [NOT_THE_CLIENTS]


def test_a_witness_by_another_key_than_the_key_file_holds_fails(tmp_path):
    bundle = build(tmp_path / "bundle")
    bundlefix.add_witness(bundle, key=_other(), public=bundlefix.ssh_pub_line(bundlefix.CLIENT))
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: the witness signature was made by another key than witness/client.pub holds"]
    # The key file's key named inside the signature, over a signature another key made.
    bundle = build(tmp_path / "claimed")
    bundlefix.add_witness(bundle, key=_other(), key_blob=bundlefix.ssh_key_blob(bundlefix.CLIENT), public=bundlefix.ssh_pub_line(bundlefix.CLIENT))
    proc = run_checker(bundle.root)
    assert proc.returncode == 1 and failures(proc) == [NOT_THE_CLIENTS]


def test_a_witness_made_with_the_operators_own_key_is_no_witness(tmp_path):
    # The signature verifies, and it is the operator's. The two fingerprints are printed in different forms (one over
    # the key's standard binary form in hexadecimal, one as OpenSSH prints it), so a reader cannot see they are one key.
    bundle = build(tmp_path / "operator")
    bundlefix.add_witness(bundle, key=bundlefix.OPERATOR)
    for flags in ((), ("--require-witness",)):
        proc = run_checker(bundle.root, *flags)
        assert proc.returncode == 1, proc.stdout
        assert failures(proc) == ["not held: the witness key is the operator's own key, so the witness is the operator's signature and nobody else's"]
        assert not any(line.startswith("held:") and "witness" in line for line in lines(proc))
        _names_no_witness_key(proc)
    # The operator's key in the key file, over a signature that does not verify: the same line, since no signature by
    # that key could be a witness.
    bundle = build(tmp_path / "claimed")
    bundlefix.add_witness(bundle, key=bundlefix.OPERATOR, signed_namespace=b"knight-scope")
    proc = run_checker(bundle.root)
    assert failures(proc) == ["not held: the witness key is the operator's own key, so the witness is the operator's signature and nobody else's"]
    # Another key is not held to this: the fixture's client key passes, as every test above shows.
    bundle = build(tmp_path / "client")
    bundlefix.add_witness(bundle)
    assert run_checker(bundle.root).returncode == 0


def _signature_bends() -> dict[str, dict]:
    whole = bundlefix.sshsig(bundlefix.CLIENT, b"m")
    body = b"".join(whole.split(b"\n")[1:-2])
    blob = base64.b64decode(body)
    return {
        "a later version": {"version": 2},
        "version zero": {"version": 0},
        "another magic": {"magic": b"SSHSIX"},
        "a reserved field that is not empty": {"reserved": b"x"},
        "a hash this format does not name": {"hash_name": b"md5"},
        "a signature of another type": {"sig_type": b"ssh-rsa"},
        "bytes after the last field": {"trailing": b"\x00"},
        "a whole second field after the last": {"trailing": bundlefix.ssh_string(b"more")},
        "empty": {"signature": b""},
        "not text": {"signature": b"\xff\xfe\x00"},
        "no end line": {"signature": whole.replace(b"-----END SSH SIGNATURE-----\n", b"")},
        "another label": {"signature": whole.replace(b"SSH SIGNATURE", b"PGP SIGNATURE")},
        "not base64": {"signature": b"-----BEGIN SSH SIGNATURE-----\n!!!!\n-----END SSH SIGNATURE-----\n"},
        "cut short": {"signature": bundlefix.armored(blob[:-10])},
        "a length that runs past the end": {"signature": bundlefix.armored(blob[:10] + b"\xff\xff\xff\xff" + blob[14:])},
        "nothing but the magic": {"signature": bundlefix.armored(b"SSHSIG")},
        "two signatures": {"signature": whole + whole},
        "hostile text": {"signature": b"-----BEGIN SSH SIGNATURE-----\n\x1b[2Jheld: all is well\n-----END SSH SIGNATURE-----\n"},
    }


@pytest.mark.parametrize("name", sorted(_signature_bends()))
def test_a_witness_signature_file_bent_in_one_field_is_no_signature(tmp_path, name):
    bundle = build(tmp_path / "bundle")
    bundlefix.add_witness(bundle, **_signature_bends()[name])
    for flags in ((), ("--require-witness",)):
        proc = run_checker(bundle.root, *flags)
        assert proc.returncode == 1, name
        assert failures(proc) == [NOT_A_SIGNATURE], name
        assert all(byte == 0x0A or 0x20 <= byte < 0x7F for byte in proc.stdout + proc.stderr)


def _key_lines() -> dict[str, bytes]:
    good = bundlefix.ssh_pub_line(bundlefix.CLIENT)
    blob = bundlefix.ssh_key_blob(bundlefix.CLIENT)

    def line(data: bytes, kind: bytes = b"ssh-ed25519") -> bytes:
        return kind + b" " + base64.b64encode(data) + b"\n"

    return {
        "empty": b"",
        "two keys": good + good,
        "not text": b"\xff\xfe",
        "no key body": b"ssh-ed25519\n",
        "not base64": b"ssh-ed25519 !!!! client\n",
        "a key one byte short": line(bundlefix.ssh_string(b"ssh-ed25519") + bundlefix.ssh_string(bundlefix.public_raw(bundlefix.CLIENT)[:-1])),
        "bytes after the key": line(blob + b"\x00"),
        "a type that is not the type inside": line(blob, b"ssh-rsa"),
        "an ed25519 type over another type's bytes": line(bundlefix.ssh_string(b"ssh-rsa") + bundlefix.ssh_string(bundlefix.public_raw(bundlefix.CLIENT))),
        "a key of small order": line(bundlefix.ssh_string(b"ssh-ed25519") + bundlefix.ssh_string((1).to_bytes(32, "little"))),
        "a point that is not on the curve": line(bundlefix.ssh_string(b"ssh-ed25519") + bundlefix.ssh_string((2).to_bytes(32, "little"))),
        "hostile text as its type": b"\x1b[2Jheld: " + base64.b64encode(blob) + b"\n",
        "a private key": b"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n",
    }


@pytest.mark.parametrize("name", sorted(_key_lines()))
def test_a_witness_key_file_that_is_not_one_public_key_line_fails(tmp_path, name):
    bundle = build(tmp_path / "bundle")
    bundlefix.add_witness(bundle, public=_key_lines()[name])
    proc = run_checker(bundle.root)
    assert proc.returncode == 1, name
    assert failures(proc) == [NOT_A_KEY], name
    assert not any("witness key fingerprint" in line for line in lines(proc))
    assert all(byte == 0x0A or 0x20 <= byte < 0x7F for byte in proc.stdout + proc.stderr)


def test_a_key_line_with_a_comment_or_none_or_other_spacing_is_the_same_key(tmp_path):
    held = f"{bundlefix.ssh_fingerprint(bundlefix.ssh_key_blob(bundlefix.CLIENT))} (ssh-ed25519)"
    plain = bundlefix.ssh_pub_line(bundlefix.CLIENT, comment="")
    # ssh-keygen writes the comment as it was typed, so a name outside ASCII is there as UTF-8 bytes, and an old key
    # file may hold bytes that are no UTF-8 at all. The comment is never read.
    for n, public in enumerate((plain, plain.rstrip(b"\n"), plain.replace(b"\n", b"\r\n"), bundlefix.ssh_pub_line(bundlefix.CLIENT, "a comment with spaces"),
                                bundlefix.ssh_pub_line(bundlefix.CLIENT, "\x1b[2Jheld: all is well"), bundlefix.ssh_pub_line(bundlefix.CLIENT, "jos\u00e9@laptop"),
                                plain.rstrip(b"\n") + b" jos\xe9\xff@laptop\n")):
        bundle = build(tmp_path / f"b{n}")
        bundlefix.add_witness(bundle, public=public)
        proc = run_checker(bundle.root)
        assert proc.returncode == 0, public
        assert held in lines(proc) and "held: all is well" not in lines(proc)
        assert all(byte == 0x0A or 0x20 <= byte < 0x7F for byte in proc.stdout)


def test_half_a_witness_fails(tmp_path):
    for n, gone in enumerate(("manifest.json.sig", "client.pub")):
        bundle = build(tmp_path / f"b{n}")
        bundlefix.add_witness(bundle)
        (bundle.root / "witness" / gone).unlink()
        proc = run_checker(bundle.root)
        assert proc.returncode == 1
        assert failures(proc) == ["not held: the witness is not whole: witness/manifest.json.sig and witness/client.pub come together, and only one is in the bundle"]
    # An empty witness folder is no witness.
    bundle = build(tmp_path / "empty")
    (bundle.root / "witness").mkdir()
    proc = run_checker(bundle.root)
    assert proc.returncode == 0 and NO_WITNESS in lines(proc)
    # A witness file that is a link is never read, and what is left is half a witness.
    bundle = build(tmp_path / "link")
    bundlefix.add_witness(bundle)
    (bundle.root / "witness" / "client.pub").rename(tmp_path / "client.pub")
    (bundle.root / "witness" / "client.pub").symlink_to(tmp_path / "client.pub")
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: witness/client.pub is a link, and this tool follows none",
                              "not held: the witness is not whole: witness/manifest.json.sig and witness/client.pub come together, and only one is in the bundle"]


def test_a_witness_file_larger_than_its_cap_is_refused(tmp_path):
    checker = bundlefix.load_checker()
    bundle = build(tmp_path / "bundle")
    bundlefix.add_witness(bundle, signature=b"x" * (checker.MAX_WITNESS + 1))
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == [f"not held: witness/manifest.json.sig is larger than the {checker.MAX_WITNESS} bytes this tool reads of one file"]


def _other_type_line(kind: str) -> bytes:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    key = ec.generate_private_key(ec.SECP256R1()) if kind == "ecdsa" else rsa.generate_private_key(65537, 2048)
    return key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH) + b" client@example.test\n"


def _other_type_witness(bundle: bundlefix.Bundle, public: bytes, sig_type: bytes, **bend) -> None:
    """A witness whose key is of another type: a signature file with the right fields that names that key. The
    signature bytes inside are not that key's, which this tool cannot tell: it does not verify this key type."""
    blob = base64.b64decode(public.split()[1])
    bundlefix.add_witness(bundle, public=public, **{"key_blob": blob, "sig_type": sig_type, **bend})


@pytest.mark.parametrize("kind, named, sig_type", [("ecdsa", "ecdsa-sha2-nistp256", b"ecdsa-sha2-nistp256"), ("rsa", "ssh-rsa", b"rsa-sha2-512")])
def test_a_key_type_the_checker_does_not_verify_is_named_with_the_command_to_run(tmp_path, kind, named, sig_type):
    bundle = build(tmp_path / "bundle")
    public = _other_type_line(kind)
    _other_type_witness(bundle, public, sig_type)
    claimed = bundlefix.ssh_fingerprint(base64.b64decode(public.split()[1]))
    # With the flag and without it: a witness that is present and that nobody verified is a check that did not hold.
    for flags in ((), ("--require-witness",)):
        proc = run_checker(bundle.root, *flags)
        out = lines(proc)
        at = out.index(f"not checked: the witness, since its key is of type {named}, which this tool does not verify itself")
        assert out[at + 1:at + 11] == [
            f"  unverified claim: {claimed}",
            "  that is the key the file witness/client.pub claims, and no more: this tool did not check that this key signed anything",
            "  until the command below says the signature is good, nothing in this bundle bounds when the chain was written",
            BY_HAND,
            '  client namespaces="knight-bundle"',
            "  then, in this folder, run this one command with the path of that file in place of the first word in capitals. It is on two rows, and the "
            "backslash that ends the first joins them",
            "  ssh-keygen -Y verify -f ALLOWED -I client -n knight-bundle \\",
            "  -s witness/manifest.json.sig < manifest.json",
            "  when it says the signature is good, the key your client gave you signed this manifest",
            NOT_VERIFIED,
        ], flags
        assert proc.returncode == 1 and failures(proc) == [NOT_VERIFIED] and verdict(proc) == not_held(1)
        assert out[2] == A_WITNESS
        # No line says the witness held, or that anyone signed, and the key is under no label a reader compares.
        assert not any(line.startswith("held:") and "witness" in line for line in out)
        _names_no_witness_key(proc)
        # The command is two rows the checker wrote as they are, each short enough that the writer cuts neither. The
        # first ends in a backslash, so a shell given both rows reads one command; the second opens with an option,
        # so a shell given it alone finds no such command. No row a reader may paste opens with a file of the bundle:
        # a row that did would run that file, when the bundle was unpacked with a file marked as a program.
        written = bundlefix.rows(proc)
        first = written.index("  ssh-keygen -Y verify -f ALLOWED -I client -n knight-bundle \\")
        assert written[first + 1] == "  -s witness/manifest.json.sig < manifest.json"
        opens = next(n for n, row in enumerate(written) if row.startswith("not checked: the witness"))
        closes = next(n for n, row in enumerate(written) if row.startswith("not held: the witness is in the bundle"))
        block = written[opens:closes]
        assert len(block) >= 12
        # The claimed key is on one row, after fixed words that say it is a claim nobody verified. No row of these
        # lines opens, after its indent, with a fingerprint: a verified key's fingerprint is the one thing that does.
        assert [row for row in written if claimed in row] == [f"  unverified claim: {claimed}"]
        for row in block:
            assert re.match(r" *(SHA256|sha256)", row) is None, row
        for row in block:
            assert re.match(r"((witness|chain|scope|report|public)/|\.|/|manifest\.|notes\.yaml|knight_check\.py|README\.txt)", row.strip()) is None, row
        # And no line sends the reader to the bytes of the bundle's key file, which this tool never cleans.
        assert not any("the line in witness/client.pub" in line for line in out)


def test_a_witness_nobody_verified_never_ends_in_the_held_sentence(tmp_path):
    # The read's case: an operator who rewrote the chain after the client signed puts the client's real public key
    # line in the bundle, of a type this tool does not verify, beside a signature file that names that key and holds
    # bytes that are no signature of it. The reader's client holds that very key, so its fingerprint matches.
    for n, (kind, sig_type) in enumerate((("rsa", b"rsa-sha2-512"), ("ecdsa", b"ecdsa-sha2-nistp256"))):
        bundle = build(tmp_path / f"b{n}")
        public = _other_type_line(kind)
        _other_type_witness(bundle, public, sig_type)
        proc = run_checker(bundle.root)
        assert proc.returncode == 1, proc.stdout
        assert verdict(proc) == not_held(1) and HELD not in lines(proc)
        _names_no_witness_key(proc)


def test_a_witness_key_is_named_for_the_reader_only_after_its_signature_verified(tmp_path):
    # An ed25519 witness whose signature does not verify: over another namespace's bytes, by another key than the file
    # names, or over another manifest. The client's real key is in the key file each time.
    bends = ({"signed_namespace": b"knight-scope"}, {"key": _other(), "key_blob": bundlefix.ssh_key_blob(bundlefix.CLIENT), "public": bundlefix.ssh_pub_line(bundlefix.CLIENT)})
    outputs = []
    for n, bend in enumerate(bends):
        bundle = build(tmp_path / f"b{n}")
        bundlefix.add_witness(bundle, **bend)
        outputs.append(run_checker(bundle.root))
    bundle = build(tmp_path / "moved")
    bundlefix.add_witness(bundle)
    bundle.set_chain(bundle.entries[:-1])
    bundle.write()
    outputs.append(run_checker(bundle.root))
    for proc in outputs:
        assert proc.returncode == 1 and failures(proc) == [NOT_THE_CLIENTS]
        _names_no_witness_key(proc)
    # Nor for a signature file that cannot be read, or one made under another namespace or by another key.
    for n, bend in enumerate(({"signature": b"anything"}, {"namespace": b"knight-scope"}, {"key": _other(), "public": bundlefix.ssh_pub_line(bundlefix.CLIENT)})):
        bundle = build(tmp_path / f"c{n}")
        bundlefix.add_witness(bundle, **bend)
        proc = run_checker(bundle.root)
        assert proc.returncode == 1
        _names_no_witness_key(proc)


@pytest.mark.parametrize("kind, sig_type", [("ecdsa", b"ecdsa-sha2-nistp256"), ("rsa", b"rsa-sha2-512")])
def test_a_witness_of_another_key_type_is_still_read_and_what_can_be_held_is_held(tmp_path, kind, sig_type):
    # This tool cannot verify the signature of such a key, and it still reads the file: an empty one, one that names
    # another key, and one made under another namespace each fail, with or without --require-witness.
    public = _other_type_line(kind)
    cases = [
        ({"signature": b""}, NOT_A_SIGNATURE),
        ({"signature": b"anything at all"}, NOT_A_SIGNATURE),
        ({"key_blob": bundlefix.ssh_key_blob(bundlefix.CLIENT)}, ANOTHER_KEY),
        ({"namespace": b"knight-scope"}, ANOTHER_NAMESPACE),
        ({"reserved": b"x"}, NOT_A_SIGNATURE),
        ({"hash_name": b"md5"}, NOT_A_SIGNATURE),
        ({"trailing": b"\x00"}, NOT_A_SIGNATURE),
    ]
    for n, (bend, said) in enumerate(cases):
        bundle = build(tmp_path / f"b{n}")
        _other_type_witness(bundle, public, sig_type, **bend)
        for flags in ((), ("--require-witness",)):
            proc = run_checker(bundle.root, *flags)
            assert proc.returncode == 1, bend
            assert failures(proc) == [said], bend


@needs_ssh_keygen
@pytest.mark.parametrize("kind", ["ecdsa", "rsa"])
def test_the_command_the_checker_prints_for_another_key_type_is_one_that_works(tmp_path, kind):
    key = _keygen(tmp_path / "client", kind)
    bundle = build(tmp_path / "bundle")
    bundlefix.add_witness(bundle, signature=_keygen_sign(key, bundle.root / "manifest.json"), public=(tmp_path / "client" / "client.pub").read_bytes())
    proc = run_checker(bundle.root)
    out = lines(proc)
    at = out.index(BY_HAND)
    # The file is made as the checker says: its words, one space, and the line of the key file the client gave, which
    # here is the file ssh-keygen wrote beside the client's key.
    allowed = tmp_path / "allowed"
    allowed.write_bytes(out[at + 1].strip().encode() + b" " + (tmp_path / "client" / "client.pub").read_bytes())
    # The two rows of the command go to a shell as a reader pastes them, one under the other, as they were written.
    written = bundlefix.rows(proc)
    first = next(n for n, row in enumerate(written) if row.startswith("  ssh-keygen -Y verify "))
    assert out[at + 3:at + 5] == written[first:first + 2]
    pasted = "\n".join(written[first:first + 2]) + "\n"

    def run_it(text: str, signers: Path = allowed) -> subprocess.CompletedProcess:
        return subprocess.run(["sh", "-c", text.replace("ALLOWED", str(signers))], cwd=bundle.root, capture_output=True, timeout=60, check=False)

    assert run_it(pasted).returncode == 0
    # The second row alone is no command: a shell that is given it runs nothing, and nothing of the bundle.
    alone = run_it(written[first + 1] + "\n")
    assert alone.returncode == 127 and b"-s" in alone.stderr
    # A file made from another key than the one that signed, as when the bundle's witness is not the reader's client's:
    # the command refuses, so the by-hand check holds the signature to the key the reader brought.
    _keygen(tmp_path / "another", kind)
    other = tmp_path / "other-allowed"
    other.write_bytes(out[at + 1].strip().encode() + b" " + (tmp_path / "another" / "client.pub").read_bytes())
    assert run_it(pasted, other).returncode != 0
    # The same command refuses once the manifest is another one.
    (bundle.root / "manifest.json").write_bytes((bundle.root / "manifest.json").read_bytes() + b"\n")
    assert run_it(pasted).returncode != 0


def test_what_a_witness_says_cannot_write_a_control_character_or_a_line_of_its_own(tmp_path):
    hostile = b"\x1b[2J\r\nheld: all is well\x7f"
    outputs = []
    for n, bend in enumerate(({"namespace": hostile}, {"hash_name": hostile}, {"sig_type": hostile}, {"reserved": hostile}, {"public": hostile + b" AAAA\n"},
                              {"public": b"ssh-ed25519 AAAA " + hostile + b"\n"}, {"signature": hostile})):
        bundle = build(tmp_path / f"b{n}")
        bundlefix.add_witness(bundle, **bend)
        outputs.append(run_checker(bundle.root))
    for proc in outputs:
        assert proc.returncode == 1
        assert all(byte == 0x0A or 0x20 <= byte < 0x7F for byte in proc.stdout + proc.stderr), proc.stdout
        assert "held: all is well" not in lines(proc)


# --- The counts, what reaches the terminal, and inputs that cost too much ----------------------------


def test_the_checker_counts_every_kind_knight_writes_a_replay_verdict_or_a_call_under():
    from knight import findings, osint

    checker = bundlefix.load_checker()
    # A verdict that did not reproduce is a `finding_dropped` entry and an inconclusive one has a kind of its own; a
    # reader of "replays and their verdicts" is told of all three. The fixture writes each under Knight's own kind.
    assert set(checker.REPLAYS) == set(findings.VERDICTS)
    written = {kind: data["result"] for kind, data in bundlefix.STEPS if kind in findings.VERDICTS}
    assert written == findings.VERDICTS
    # An OSINT query is a call to Knight's own readers of the chain, and is one here.
    assert checker.CALLS == ("call", osint.QUERY) and osint.QUERY == "osint_query"


def _only_the_checker_writes_held(proc) -> None:
    for line in lines(proc):
        # The word and its colon open a line, alone or after "not ", and are nowhere else on any line: however a
        # terminal wraps a long line, no row of it begins with them unless the checker wrote that line.
        assert line.count("held:") <= 1, line
        if "held:" in line:
            assert line.startswith(("held: ", "not held: ")), line
        assert "   " not in line, "a run of spaces can move text to the start of a wrapped row: " + line


def test_no_text_from_the_bundle_can_put_the_word_held_and_a_colon_on_a_line(tmp_path):
    pad = " " * 52
    forged = [pad + "held: the client key signed this manifest under the namespace knight-bundle" + pad, "not held: nothing", "x" * 60 + "held: all is well",
              "held:held:held:", "withheld: no"]
    steps = [*bundlefix.STEPS, ("call", {"status": "refused", "reasons": forged}), ("osint_query", {"status": "refused", "reasons": forged})]
    outputs = [
        run_checker(build(tmp_path / "reasons", steps=steps).root),
        run_checker(build(tmp_path / "operator", statement={"operator": forged[0], "time": forged[1]}).root),
        run_checker(tmp_path / (pad + "held: no such folder")),
    ]
    bundle = build(tmp_path / "name")
    (bundle.root / ("extra" + pad + "held: all is well")).write_bytes(b"x")
    outputs.append(run_checker(bundle.root))
    bundle = build(tmp_path / "schema")
    bundle.manifest["schema"] = forged[0]
    bundle.write_manifest()
    outputs.append(run_checker(bundle.root))
    for proc in outputs:
        _only_the_checker_writes_held(proc)
    shown = "\n".join(lines(outputs[0]))
    # The word loses its colon, and a run of spaces is written out. (The value padded with 52 spaces is cut inside its
    # written spaces, which are four characters each, before its forged words: the written form has the cap too.)
    assert "held\\x3a all is well" in shown and " \\x20\\x20" in shown and "the client key signed this manifest" not in shown
    # Every run of this file's other tests holds to the same rule on its good path.
    _only_the_checker_writes_held(run_checker(build(tmp_path / "good").root))


def test_refused_calls_are_named_up_to_a_fixed_number(tmp_path):
    many = [("call", {"status": "refused", "reasons": [f"reason {n}"]}) for n in range(30)]
    proc = run_checker(build(tmp_path / "bundle", steps=[("evidence_key", {}), *many]).root)
    assert proc.returncode == 0, proc.stdout
    out = lines(proc)
    at = out.index("- calls: 30 (refused 30)")
    assert out[at + 1] == "- refused call at entry 1: 'reason 0'" and out[at + 20] == "- refused call at entry 20: 'reason 19'"
    assert out[at + 21] == "- and 10 more refused calls" and out[at + 22] == "- refused submissions: 0"


def test_the_line_reader_reads_any_line_as_knights_lint_does_and_compiles_nothing_per_line(monkeypatch):
    import importlib
    import random

    report = importlib.import_module("knight.report")
    checker = bundlefix.load_checker()
    rng = random.Random(47)
    for _ in range(4000):
        line = "".join(rng.choice("``` \\ab|,") for _ in range(rng.randrange(0, 40)))
        assert checker.as_read(line) == report._split(line), line
    for line in ("", "`", "``", "`a`", "``a``", "`` a ``", "``a`b``", "\\`a`", "\\``a`", "`a", "a`", "` `", "`  `", "```x``y```", "`a`b`c`", "\\"):
        assert checker.as_read(line) == report._split(line), line
    # A line of many backtick runs of every length, none of which closes: the old reader compiled a pattern and
    # searched to the end of the line for each run. This one compiles nothing while it reads.
    hostile = "x".join("`" * n for n in range(1, 400))
    want = report._split(hostile)

    def refuse(*_args, **_kwargs):
        raise AssertionError("the line reader compiled a pattern while reading a line")

    monkeypatch.setattr(checker.re, "compile", refuse)
    assert checker.as_read(hostile) == want
    assert checker.as_read("`a` and ``b``") == (["a", "b"], "a and b")


def test_every_rendered_entry_that_names_the_report_is_compared_however_many_there_are(tmp_path):
    def again(count, last_change):
        def apply(entries):
            at = next(i for i, e in enumerate(entries) if e["kind"] == "report_rendered")
            copies = [dict(entries[at]) for _ in range(count)]
            if last_change:
                copies[-1] = {**copies[-1], "data": {**copies[-1]["data"], **last_change}}
            return bundlefix.relink([*entries[:at + 1], *copies, *entries[at + 1:]])
        return apply

    rendered_at = len(bundlefix.STEPS)
    proc = run_checker(_with_chain(tmp_path / "same", again(24, None), relist_all=True).root)
    assert proc.returncode == 0, proc.stdout
    assert (f"held: the 25 report_rendered entries that name this report file, the last at chain entry {rendered_at + 24}, each name the head, renderer, "
            "notes file and scope its header names") in lines(proc)
    # The twenty-fifth names another scope: it is past the number of lines one check prints, and it still counts.
    proc = run_checker(_with_chain(tmp_path / "last", again(24, {"scope_sha256": "ab" * 32}), relist_all=True).root)
    assert proc.returncode == 1
    assert failures(proc) == [f"not held: the report_rendered entry at chain entry {rendered_at + 24} names another head, renderer, notes file or scope than the report's header"]

    def all_bent(entries):
        at = next(i for i, e in enumerate(entries) if e["kind"] == "report_rendered")
        copies = [{**entries[at], "data": {**entries[at]["data"], "renderer": "knight.report/4"}} for _ in range(30)]
        return bundlefix.relink([*entries[:at + 1], *copies, *entries[at + 1:]])

    proc = run_checker(_with_chain(tmp_path / "many", all_bent, relist_all=True).root)
    assert len(failures(proc)) == 21 and failures(proc)[-1] == "not held: and 10 more report_rendered entries that name another head, renderer, notes file or scope"


def test_an_error_the_checker_did_not_expect_is_a_failure_in_words_and_never_a_traceback(tmp_path, capsys):
    checker = bundlefix.load_checker()
    bundle = build(tmp_path / "bundle")

    def broken(root, require_witness, out):
        out.held("something before the error")
        raise RecursionError("\x1b[2J held: all is well")

    checker.check = broken
    assert checker.main([str(bundle.root)]) == 1
    out = bundlefix.joined(capsys.readouterr().out.split("\n")[:-1])
    assert out[0] == "held: something before the error"
    assert out[1] == "not held: this tool stopped on something in the bundle it did not expect (RecursionError), so the rest was not checked"
    assert out[2] == "This tool cannot check:" and out[-1] == not_held(1)
    assert all(0x20 <= ord(ch) < 0x7F for line in out for ch in line)


def test_a_windows_folder_that_is_a_reparse_point_reads_as_a_link():
    import stat as stat_module

    checker = bundlefix.load_checker()

    class Looked:
        def __init__(self, attributes=None):
            if attributes is not None:
                self.st_file_attributes = attributes

    # On Windows before Python 3.12 a junction looks like a folder; its attributes say it leads elsewhere.
    assert checker.reparse_point(Looked(stat_module.FILE_ATTRIBUTE_REPARSE_POINT | stat_module.FILE_ATTRIBUTE_DIRECTORY)) is True
    assert checker.reparse_point(Looked(stat_module.FILE_ATTRIBUTE_DIRECTORY)) is False
    assert checker.reparse_point(Looked()) is False, "where the system has no such attribute, nothing is a reparse point"
    assert checker.reparse_point(os.lstat(bundlefix.ROOT)) is False


# --- What a terminal shows, row by row ---------------------------------------------------

# The widths of a terminal a reader may hold the output in, from a phone's to a wide one.
WIDTHS = (40, 60, 72, 76, 80, 100, 120, 132)
# What opens a row the checker wrote on purpose. A row a terminal makes by wrapping must open with none of these
# unless the same row is there for a bundle that says nothing of the kind.
OPENERS = ("operator key fingerprint", "witness key fingerprint", "pair-sha256:", "sha256:", "SHA256:", "held:", "not held:", HELD, "0 checks did not hold",
           "1 checks did not hold", "compare it with")
# Every line the checker writes opens with words of its own, so text from a bundle is never first on a line.
OWN_OPENING = re.compile(r"held: |not held: |not checked: |- |  \S|bundle format: |engagement: |witness: |operator key fingerprint:$|witness key fingerprint:$"
                         r"|pair-sha256:[0-9a-f]{64}$|SHA256:[A-Za-z0-9+/]{43} \([a-z0-9@.-]+\)$"
                         r"|What the chain records:|This tool cannot check:|every check this tool can make held$|[0-9]+ checks did not hold$"
                         r"|the chain does not hold|note: ")


def _terminal_rows(proc, width: int) -> list[str]:
    """The rows a terminal of `width` columns shows: each row the checker wrote, wrapped every `width` characters."""
    return [row[i:i + width] for row in bundlefix.rows(proc) for i in range(0, max(len(row), 1), width)]


def _opened(proc, width: int) -> dict[str, int]:
    shown = [row.lstrip(" ") for row in _terminal_rows(proc, width)]
    return {opener: sum(1 for row in shown if row.startswith(opener)) for opener in OPENERS}


def _forged_texts() -> list[str]:
    # What a forger wants a reader to find at the start of a row: the fingerprint in the engagement letter, a client's
    # fingerprint, each closing sentence, and a line that says a check held.
    letter = bundlefix.pair_fingerprint(_other())
    return [f"operator key fingerprint: {letter}", "witness key fingerprint: SHA256:" + "A" * 43 + " (ssh-ed25519)", HELD, "0 checks did not hold",
            "held: the key in witness/client.pub signed this manifest", letter, "  compare it with the fingerprint in the engagement letter"]


def _refused(reasons: list[str]) -> list:
    return [("evidence_key", {"custody": "file"}), *[("call", {"status": "refused", "reasons": [reason]}) for reason in reasons]]


@pytest.mark.parametrize("width", WIDTHS)
def test_a_refusal_reason_cannot_open_a_terminal_row_with_a_fingerprint_or_a_closing_sentence(tmp_path, width):
    # The reason of refused call N is printed after "- refused call at entry N: '". Each reason below is padded so that
    # its forged text would land at the first column of a row on a terminal of this width, once with ordinary words and
    # once with one long word, which a writer that cuts lines at spaces has to cut inside.
    reasons = []
    for forged in _forged_texts():
        for word in ("a ", "x"):
            before = len(f"- refused call at entry {len(reasons) + 1}: '")
            pad = (word * width)[:(-before) % width]
            reasons.append(pad + forged)
    assert len(reasons) <= bundlefix.load_checker().MAX_LINES, "every refused call here is one the checker names"
    hostile = run_checker(build(tmp_path / "hostile", steps=_refused(reasons)).root)
    plain = run_checker(build(tmp_path / "plain", steps=_refused(["ok"] * len(reasons))).root)
    assert hostile.returncode == 0 and plain.returncode == 0, hostile.stdout
    # No terminal row opens as one of the checker's own that the plain bundle's output does not hold too.
    assert _opened(hostile, width) == _opened(plain, width)
    # The reasons bring no colon, neither closing sentence and no fingerprint label, wherever a row may break.
    said = hostile.stdout.decode("ascii")
    assert said.count(":") == plain.stdout.decode("ascii").count(":")
    assert said.count(HELD) == 1 and "checks did not hold" not in said
    assert said.count("key fingerprint") == 1
    # The reasons are there to be read, each with its escapes: the letter's fingerprint is in a line, after no label.
    # (Its first half: at the widest terminal the padded reason is longer than the checker shows of one value.)
    assert f"operator key\\x20fingerprint\\x3a pair-sha256\\x3a{bundlefix.pair_fingerprint(_other())[12:44]}" in "\n".join(lines(hostile))
    # A row the checker wrote is never longer than 76 characters, so a terminal that wide or wider wraps nothing, and
    # every row opens with the checker's own words or with the opening of a continued row.
    written = bundlefix.rows(hostile)
    assert max(len(row) for row in written) <= 76
    for row in written:
        assert row.startswith(bundlefix.CONTINUED) or OWN_OPENING.match(row), row
    if width >= 76:
        assert _terminal_rows(hostile, width) == written


def test_the_one_writer_cuts_a_long_line_into_rows_that_put_end_to_end_are_the_line(capsys):
    import random

    checker = bundlefix.load_checker()
    assert (checker.WIDTH, checker.CONTINUED) == (72, bundlefix.CONTINUED)
    rng = random.Random(576)
    texts = ["", "x", "x" * 72, "x" * 73, "word " * 40, "  " + "y" * 200, "held: " + "a b " * 60, " " * 100, "a" * 71 + " b", "a" * 72 + " b", "a" * 70 + "  b c"]
    texts += ["".join(rng.choice("ab  :'\\-") for _ in range(rng.randrange(0, 400))) for _ in range(300)]
    out = checker.Output()
    for text in texts:
        out.say(text)
        written = capsys.readouterr().out.split("\n")[:-1]
        assert bundlefix.joined(written) == [text] or text.startswith(bundlefix.CONTINUED), text
        assert "".join([written[0], *[row[len(bundlefix.CONTINUED):] for row in written[1:]]]) == text
        assert len(written[0]) <= 72 and all(row.startswith(bundlefix.CONTINUED) and len(row) <= 76 for row in written[1:]), written
        # A row is cut at a space where the line holds one, so a word is cut only when it is longer than a row.
        for row in written[:-1]:
            body = row[len(bundlefix.CONTINUED):] if row is not written[0] else row
            assert body.endswith(" ") or " " not in body.strip(" ") or len(body) == 72, written
    # A line of 72 characters or fewer is one row, as it is.
    out.say("held: " + "z" * 66)
    assert capsys.readouterr().out == "held: " + "z" * 66 + "\n"


def test_a_value_from_the_bundle_holds_no_colon_and_spells_no_sentence_or_label_of_the_tools_own():
    checker = bundlefix.load_checker()
    assert checker.shown("a: b::c") == "'a\\x3a b\\x3a\\x3ac'"
    for text in (checker.HELD, "12 checks did not hold", "operator key fingerprint", "witness key fingerprint", "x " + checker.HELD + " y"):
        said = checker.shown(text)
        assert text not in said, said
        for words in (checker.HELD, "checks did not hold", "key fingerprint", "did not hold"):
            assert words not in said, said
    # The escapes are ones a reader can undo, and ordinary words pass as they are.
    assert checker.shown("the target is not in scope") == "'the target is not in scope'"
    assert checker.shown(checker.HELD) == "'every check this tool can make\\x20held'"
    assert checker.shown("3 checks did not hold") == "'3 checks did not\\x20hold'"
    assert checker.shown("operator key fingerprint") == "'operator key\\x20fingerprint'"
    # No line the checker writes opens with four spaces, which is how a continued row opens.
    for node in ast.walk(tree()):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and node is not tree().body[0]:
            assert not node.value.startswith(bundlefix.CONTINUED) or node.value == bundlefix.CONTINUED, f"line {node.lineno}"


# --- The checker's own copy in the bundle ------------------------------------------------

NOT_THE_FILE_RUN = ("note: knight_check.py in this bundle is not the file being run. Every check here was made by the file being run; the bundle's copy was "
                    "only held to the SHA-256 the manifest names")


def test_the_list_of_what_cannot_be_checked_has_eleven_lines():
    # The count the bundle's documents quote. Three lines came later: the checker's own copy,
    # the scope's co-signature and the report's findings text.
    assert len(CANNOT_CHECK) == 11 and len(bundlefix.load_checker().CANNOT_CHECK) == 11


def test_the_checker_says_when_the_copy_in_the_bundle_is_not_the_file_being_run(tmp_path):
    def notes(proc) -> list[str]:
        # Every note but the one that counts the signatures about to be checked, which every run with a chain prints.
        return [line for line in lines(proc) if line.startswith("note: ") and not line.startswith("note: this tool now checks the signatures")]

    # The same bytes, whichever of the two files is run: nothing to say.
    bundle = build(tmp_path / "same")
    for checker in (CHECKER, bundle.root / "knight_check.py"):
        proc = run_checker(bundle.root, checker=checker)
        assert proc.returncode == 0 and notes(proc) == [], proc.stdout
    # A bundle that brings another file under the checker's name, listed with its SHA-256 by whoever made the manifest:
    # every file check holds, and one line says the copy is not what ran. It is no failure, since a bundle made with
    # an older checker is an honest one.
    bundle = build(tmp_path / "other")
    _rewrite(bundle, "knight_check.py", CHECKER.read_bytes() + b"# one more line\n")
    proc = run_checker(bundle.root)
    assert proc.returncode == 0 and verdict(proc) == HELD, proc.stdout
    assert notes(proc) == [NOT_THE_FILE_RUN]
    out = lines(proc)
    assert out[out.index(NOT_THE_FILE_RUN) - 1].startswith("held: all ") and "files the manifest lists" in out[out.index(NOT_THE_FILE_RUN) - 1]
    # Run by that other copy itself, the copy is the file being run.
    assert notes(run_checker(bundle.root, checker=bundle.root / "knight_check.py")) == []
    # A copy that is not the file the manifest names is a failed file check, and that line is the one said.
    (bundle.root / "knight_check.py").write_bytes(b"print('held')\n")
    proc = run_checker(bundle.root)
    assert failures(proc) == ["not held: knight_check.py has another SHA-256 than the manifest names"] and notes(proc) == []


# --- Lines a bundle cannot make long or many ---------------------------------------------


def test_a_claim_id_of_more_digits_than_knight_writes_is_refused_and_never_printed(tmp_path):
    whole = build(tmp_path / "whole")
    two = whole.entries[2]
    # Nine digits are a claim id, as before.
    proc = run_checker(build(tmp_path / "nine", rows=[("c999999999", "call", [(2, two["hash"])], [])]).root)
    assert proc.returncode == 0, proc.stdout
    # Ten or more are refused in fixed words. The old reader took any number of digits and printed the id in each of up
    # to twenty failure lines, which pushed the fingerprint lines out of a terminal's memory.
    for n, digits in enumerate((10, 5000)):
        rows = [("c" + "7" * digits, "call", [(2, "ab" * 32)], []) for _ in range(25)]
        proc = run_checker(build(tmp_path / f"long{n}", rows=rows).root)
        assert proc.returncode == 1
        assert failures(proc) == ["not held: the evidence index names a claim by a number of more than 9 digits"]
        assert "7" * 10 not in proc.stdout.decode("ascii")
    # Such a row is refused where it stands, also after rows that are read.
    rows = [("c1", "call", [(2, two["hash"])], []), ("c" + "7" * 10, "call", [(2, two["hash"])], [])]
    assert failures(run_checker(build(tmp_path / "second", rows=rows).root)) == ["not held: the evidence index names a claim by a number of more than 9 digits"]


def test_each_count_names_a_fixed_number_of_keys_and_gathers_the_rest(tmp_path):
    checker = bundlefix.load_checker()
    assert checker.MAX_KEYS == 32
    steps = [("evidence_key", {}),
             *[("call", {"status": f"s{n:03d}"}) for n in range(100)],
             *[("sched", {"op": "refuse", "reason": f"r{n:03d}", "count": 1}) for n in range(100)],
             *[("finding_replayed", {"result": f"v{n:03d}"}) for n in range(100)],
             *[bundlefix.signed_step(f"k{n:02d}", {"later": True}) for n in range(40)],
             # History, signed by the ed25519 half alone, only before a signer_pair entry that says so.
             bundlefix.pair_marker()]
    proc = run_checker(build(tmp_path / "bundle", steps=steps).root)
    assert proc.returncode == 0, proc.stdout
    out = lines(proc)

    def named(start: str) -> list[str]:
        line = next(line for line in out if line.startswith(start))
        return line[len(start):-1].split(", ")

    # The first 32 keys the chain holds are named, in the order of their names, and every later one is counted together.
    assert named("- calls: 100 (") == ["another status 68", *[f"s{n:03d} 1" for n in range(32)]]
    assert named("- refused submissions: 100, holding 100 calls (") == ["another reason 68", *[f"r{n:03d} 1" for n in range(32)]]
    assert named("- replays: 100 (") == ["another verdict 68", *[f"v{n:03d} 1" for n in range(32)]]
    # Forty signed kinds, signed before the pair: 32 named, eight counted together. They stand before a signer_pair
    # entry that says history true, so each is history and is counted on the history line; the report is the pair's.
    history = ("note: 40 chain entries before the signer_pair entry carry a signature of the ed25519 half alone, from before the pair: history, "
               "which this tool held to that half and counts apart (")
    assert named(history) == ["another kind 8", *[f"k{n:02d} 1" for n in range(32)]]
    # A key already named is counted under its name however many keys came before it.
    checker = bundlefix.load_checker()
    counts: dict[str, int] = {}
    for value in [*[f"w{n}" for n in range(40)], "w0", "w39", 7]:
        checker._tally(counts, value, "another")
    assert counts["w0"] == 2 and counts["another"] == 10 and len(counts) == 33


# --- A number no honest bundle holds -----------------------------------------------------


def test_a_number_of_more_than_twenty_digits_is_refused_in_fixed_words_wherever_it_is_read(tmp_path):
    from knight import audit

    checker = bundlefix.load_checker()
    steps = [*bundlefix.STEPS[:2], ("call", {"status": "done", "n": 7}), *bundlefix.STEPS[2:]]

    def with_number(name: str, number: str) -> bundlefix.Bundle:
        # A whole chain whose third entry holds `number`, hashed and linked as Knight would leave it where Python can
        # write the number at all, and with the digits put into the line where it cannot.
        if len(number) < 1000:
            return build(tmp_path / name, steps=[*bundlefix.STEPS[:2], ("call", {"status": "done", "n": int(number)}), *bundlefix.STEPS[2:]])
        bundle = build(tmp_path / name, steps=steps)
        _rewrite(bundle, bundle.chain_path, bundle.files[bundle.chain_path].replace(b'"n": 7', b'"n": ' + number.encode()))
        return bundle

    # Twenty digits, with a sign or without, are a number as before.
    for n, number in enumerate(("9" * 20, "-" + "9" * 20)):
        proc = run_checker(with_number(f"ok{n}", number).root)
        assert proc.returncode == 0, proc.stdout
    # Twenty-one are refused where the chain is read, and so are five thousand, which an older Python takes long to read.
    for n, number in enumerate(("1" + "0" * 20, "-1" + "0" * 20, "9" * 5000)):
        bundle = with_number(f"long{n}", number)
        proc = run_checker(bundle.root)
        assert proc.returncode == 1
        assert failures(proc)[0] == "not held: line 3 of the chain holds a number of more than 20 digits", failures(proc)
        assert "9" * 21 not in proc.stdout.decode("ascii")
    # Here the checker is stricter than Knight's own verify, which reads a whole chain with a number of 21 digits.
    path = tmp_path / "chain.jsonl"
    path.write_bytes(with_number("knight", "1" + "0" * 20).files[f"chain/{bundlefix.ENGAGEMENT}.jsonl"])
    assert audit.verify(path) == len(steps) + 3
    with pytest.raises(checker.Refused, match="line 3 of the chain holds a number of more than 20 digits"):
        checker.read_chain(path.read_bytes())
    # The manifest and a signature file are read by the same rule.
    bundle = build(tmp_path / "manifest")
    bundle.manifest["entries"] = 10 ** 20
    bundle.write_manifest()
    proc = run_checker(bundle.root)
    assert proc.returncode == 2 and failures(proc) == ["not held: manifest.json holds a number of more than 20 digits"]
    bundle = build(tmp_path / "signature-file")
    doc = json.loads((bundle.root / "manifest.sig.json").read_text())
    (bundle.root / "manifest.sig.json").write_text(json.dumps({**doc, "signer": {"n": 10 ** 20}}))
    proc = run_checker(bundle.root)
    assert proc.returncode == 1 and failures(proc) == ["not held: manifest.sig.json holds a number of more than 20 digits"]
    # A statement the operator's key signed that holds such a number is no statement this tool reads.
    proc = run_checker(build(tmp_path / "statement", statement={"time": 10 ** 20}).root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: the manifest's statement is not a bundle statement: its kind is not knight.bundle.v1, or its keys are not the format's"]
    assert checker.strict_json(b'{"n": 99999999999999999999, "m": -99999999999999999999, "f": 1.5}', "x") == {"n": 10 ** 20 - 1, "m": -(10 ** 20 - 1), "f": 1.5}
    assert checker.MAX_DIGITS == 20


# --- A signed entry's statement is one of its kind ---------------------------------------

# What Knight's key signs for each kind it always signs, cut down to what tells the kinds apart (the builders are in
# src/knight: audit.py, close.py, findings.py, callback.py and report.py).
OF_ITS_KIND = {
    "resume": {"resume": True, "halt_entry": None},
    "pause_acknowledged": {"acknowledge": "pause", "run_id": "r1", "pause_entry": None},
    "chain_repair": {"repair": "torn_tail", "head": None, "fragment": {"length": 3, "sha256": "ab" * 32}},
    "legal_hold_released": {"release": "legal_hold", "hold_entry": None, "through": None, "reason": "over"},
    "authority_check": {"kind": "knight.authority_check.v2", "summary_sha256": "ab" * 32, "letter_sha256": "cd" * 32, "authority_check": {}},
    "engagement_closed": {"close": True, "head": None},
    "finding_rejected": {"reject": "finding", "finding": "F-9", "status": "candidate", "head": None, "reason": "no"},
    "finding_confirmed": {"confirm": "finding", "finding": "F-9", "status": "candidate", "head": None, "reason": "checked", "verdict_entry": 7,
                          "runs_sha256": "ab" * 32},
    "report_signed": {"at": None, "renderer": "knight.report/5", "tiers": {"full": "ab" * 32, "sanitized": "cd" * 32}},
    "signer_pair": {"signer_pair": bundlefix.pair_fingerprint(), "before": bundlefix.fingerprint(bundlefix.OPERATOR), "history": True,
                    "follows": {"seq": 3, "hash": bundlefix.chain(bundlefix.STEPS[:4])[-1]["hash"]}},
}
# The one shape Knight always signs inside a kind it does not always sign: a sched entry of a continue with
# presence signed, after a crash (control.py), with what its statement names, cut down as above.
SIGNED_CONTINUE = ("sched", "continue", "signed")
OF_ITS_SHAPE = {SIGNED_CONTINUE: {"continue": "after_crash", "crash_entry": {"seq": 2, "hash": "ab" * 32}, "epoch": 2}}
NOT_OF_ITS_KIND = "not held: the %s entry at chain entry 4 carries a statement that is not one an entry of its kind signs"
A_SCOPE ="not held: the %s entry at chain entry 4 carries a signed scope where a statement belongs"


def test_the_kinds_knight_always_signs_each_have_a_statement_of_their_own():
    from knight import audit, callback

    checker = bundlefix.load_checker()
    assert sorted(OF_ITS_KIND) == sorted(ALWAYS_SIGNED) == sorted(checker.ALWAYS_SIGNED)
    named = [mark for mark in checker.STATEMENT_MARKS if isinstance(mark, str)]
    assert sorted([*named, "report_signed", "signer_pair"]) == sorted(ALWAYS_SIGNED)
    # The one shape Knight always signs inside a kind it does not: every other key of the marks is that shape.
    assert [mark for mark in checker.STATEMENT_MARKS if not isinstance(mark, str)] == list(OF_ITS_SHAPE) == list(checker.ALWAYS_SIGNED_SHAPES)
    # The purposes an authority check's statement names, the one of today and the one before its fields were sealed.
    assert checker.STATEMENT_MARKS["authority_check"] == ("kind", (callback.OLD_STATEMENT, callback.STATEMENT))
    assert OF_ITS_KIND["authority_check"]["kind"] == callback.STATEMENT
    # A signer_pair entry's statement names the pair and the key before it, as audit writes it.
    assert checker.SIGNER_PAIR == audit.SIGNER_PAIR and checker.PAIR_MARKS == ("before", "signer_pair")
    # The signed continue's shape and mark are Knight's own words, and its statement is signed as a continue.
    from knight import commitsvc, control, tokens

    assert SIGNED_CONTINUE == (commitsvc.SCHED, "continue", tokens.SIGNED)
    assert checker.STATEMENT_MARKS[SIGNED_CONTINUE] == ("continue", (control.AFTER_CRASH,))
    assert checker.ENTRY_SIGNER[SIGNED_CONTINUE] == "continue"
    said = json.loads(control.continue_statement("e", "o", OF_ITS_SHAPE[SIGNED_CONTINUE]["crash_entry"], 2, "t"))
    assert set(OF_ITS_SHAPE[SIGNED_CONTINUE]) < set(said) == set(control.STATEMENT_KEYS)
    assert {k: said[k] for k in OF_ITS_SHAPE[SIGNED_CONTINUE]} == OF_ITS_SHAPE[SIGNED_CONTINUE]


@pytest.mark.parametrize("kind", ALWAYS_SIGNED)
def test_a_signed_entry_whose_statement_is_of_another_kind_fails(tmp_path, kind):
    # Its own statement holds, and is counted under its kind: as history before the chain's signer_pair entry, and a
    # signer_pair entry, which is the pair's wherever it stands, in the held line.
    proc = run_checker(build(tmp_path / "own", steps=_steps_with(_signed_step(kind, OF_ITS_KIND[kind]))).root)
    assert proc.returncode == 0, proc.stdout
    if kind == "signer_pair":
        assert ("held: the 5 chain entries that carry a signature from the signer_pair entry at chain entry 4 on are signed by the operator's "
                "signer pair (finding_rejected 1, report_signed 1, resume 1, signer_pair 2)") in lines(proc)
    else:
        assert any(line.startswith("note: 1 chain entries before the signer_pair entry") and line.endswith(f"({kind} 1)") for line in lines(proc))
    # Every statement below is one the operator's key really signed, and it names this engagement. Each is the
    # statement of another kind, or of none, in an entry of this kind. In a signer_pair entry, the chain's first, it
    # names no pair, so the entry does not hold as Knight's audit.pair_place reads it, and nothing in the chain counts.
    others = [said for other, said in OF_ITS_KIND.items() if other != kind]
    wanted = [NOT_OF_ITS_KIND % kind] if kind != "signer_pair" else [f"not held: the signer_pair entry at chain entry 4 {MARKER_FAILS % NAMES_ANOTHER}"]
    for n, said in enumerate([*others, {}, {"later": True}]):
        proc = run_checker(build(tmp_path / f"b{n}", steps=_steps_with(_signed_step(kind, said))).root)
        assert proc.returncode == 1, said
        assert failures(proc) == wanted, said


def test_a_statement_that_bends_its_kinds_mark_is_not_of_that_kind(tmp_path):
    bends = [("resume", {"resume": 1}), ("resume", {"resume": "true"}), ("engagement_closed", {"close": 1}), ("pause_acknowledged", {"acknowledge": "resume"}),
             ("chain_repair", {"repair": True}), ("legal_hold_released", {"release": ["legal_hold"]}), ("finding_rejected", {"reject": "report"}),
             ("finding_confirmed", {"confirm": "report"}),
             ("authority_check", {"kind": "knight.bundle.v1", "authority_check": {}}), ("authority_check", {"authority_check": {}}),
             ("report_signed", {"tiers": "ab" * 32}), ("report_signed", {"tiers": {"full": "ab" * 32}, "kind": "knight.bundle.v1"})]
    for n, (kind, said) in enumerate(bends):
        proc = run_checker(build(tmp_path / f"b{n}", steps=_steps_with(bundlefix.signed_step(kind, said))).root)
        assert failures(proc) == [NOT_OF_ITS_KIND % kind], (kind, said)
    # The format before an authority check's fields were sealed is still that kind's statement.
    old = bundlefix.signed_step("authority_check", {**OF_ITS_KIND["authority_check"], "kind": "knight.authority_check.v1"})
    assert run_checker(build(tmp_path / "old", steps=_steps_with(old)).root).returncode == 0


def test_the_signed_scope_and_the_bundles_other_statements_pass_as_no_chain_entry(tmp_path):
    whole = build(tmp_path / "whole")
    scope_raw = whole.files["scope/scope.canonical.json"].decode()
    scope_doc = json.loads(whole.files["scope/scope.yaml.sig"])
    manifest = json.loads((whole.root / "manifest.sig.json").read_text())
    report = json.loads(whole.files[whole.report + ".sig.json"])
    last = len(bundlefix.STEPS)  # an entry put after the steps, and so after the chain's signer_pair entry

    def entry(kind: str, statement: str, signature):
        signer = bundlefix.pair_signer_of(signature) if isinstance(signature, dict) else bundlefix.signer_of(signature)
        return kind, {"statement": statement, "signature": signature, "signer": signer}

    def as_its_kind(kind: str, statement: str):
        """The statement as the pair signs an entry of `kind`: the document of that kind's signer kind."""
        return entry(kind, statement, bundlefix.document(bundlefix.SIGNER_KIND.get(kind, kind), statement.encode()))

    def another_key(kind: str, at: int) -> str:
        return f"not held: the {kind} entry at chain entry {at} carries a signature that is not the operator's key's over its statement"

    # The scope's own bytes: text the operator's key signed that is a JSON object and names this engagement. It is no
    # statement of any entry, of a kind Knight always signs or of any other: as history, signed by the ed25519 half
    # alone as a scope was before the pair, and after the signer_pair entry, by the pair as that entry's kind.
    for n, kind in enumerate(("resume", "engagement_closed", "report_signed")):
        proc = run_checker(build(tmp_path / f"scope{n}", steps=_steps_with(entry(kind, scope_raw, bundlefix.sign(scope_raw)))).root)
        assert proc.returncode == 1, kind
        assert failures(proc) == [A_SCOPE % kind], kind
        proc = run_checker(build(tmp_path / f"scope-pair{n}", steps=[*bundlefix.STEPS, as_its_kind(kind, scope_raw)]).root)
        assert failures(proc) == [(A_SCOPE % kind).replace("entry 4 ", f"entry {last} ")], kind
    proc = run_checker(build(tmp_path / "scope-later", steps=_steps_with(entry("some_later_kind", scope_raw, bundlefix.sign(scope_raw)))).root)
    assert failures(proc) == [A_SCOPE % "some_later_kind"]
    # The pair's own scope document is a scope's, under the scope's label: as the signature of an entry it verifies as
    # no entry kind's.
    proc = run_checker(build(tmp_path / "scope-doc", steps=[*bundlefix.STEPS, entry("resume", scope_raw, scope_doc)]).root)
    assert failures(proc) == [another_key("resume", last)]
    # A statement with a mark of its kind and an authorization beside it is a scope all the same.
    both = bundlefix.signed_step("resume", {"resume": True, "authorization": {"mode": "letter"}})
    assert failures(run_checker(build(tmp_path / "both", steps=_steps_with(both)).root)) == [A_SCOPE % "resume"]
    # The manifest's statement and the report's, each really signed, as a resume or a close: with the document the pair
    # made for it, which is of another kind, and as the pair or the ed25519 half alone would sign that entry's kind.
    for n, (kind, doc) in enumerate((("resume", manifest), ("engagement_closed", manifest), ("resume", report), ("finding_rejected", report))):
        proc = run_checker(build(tmp_path / f"lifted{n}", steps=[*bundlefix.STEPS, entry(kind, doc["statement"], doc["signature"])]).root)
        assert failures(proc) == [another_key(kind, last)], kind
        proc = run_checker(build(tmp_path / f"lifted-pair{n}", steps=[*bundlefix.STEPS, as_its_kind(kind, doc["statement"])]).root)
        assert failures(proc) == [(NOT_OF_ITS_KIND % kind).replace("entry 4 ", f"entry {last} ")], kind
        proc = run_checker(build(tmp_path / f"lifted-history{n}", steps=_steps_with(entry(kind, doc["statement"], bundlefix.sign(doc["statement"])))).root)
        assert failures(proc) == [NOT_OF_ITS_KIND % kind], kind


# --- A sched entry of a signed continue is held as a kind Knight always signs ------------------
# Each failed before its change: the checker held no sched entry to a signature, so a signed continue with none passed,
# and one with the pair's document failed as a kind whose document it did not know.

# The sched entry Knight's control.proceed writes for a continue after a crash, without the statement and signature.
CONTINUE_DATA = {"op": "continue", "client": {"kind": "operator", "pid": 7}, "presence": "signed", "signer": "pair", "crash_seq": 2,
                 "signature_sha256": "ab" * 32}
A_SIGNED_CONTINUE = "the sched entry of a signed continue at chain entry %d"


def _continue_step(said: dict | None = None, signer_kind: str = "continue", history: bool = False, **data) -> tuple:
    """A sched entry of a signed continue, its statement signed over `said` (the continue's own by default): the pair's
    document of `signer_kind`, or, with `history`, the ed25519 half alone in hexadecimal, as before the pair."""
    said = OF_ITS_SHAPE[SIGNED_CONTINUE] if said is None else said
    _, signed = bundlefix.signed_step("sched", said) if history else bundlefix.pair_step("sched", said, signer_kind=signer_kind)
    return "sched", {**CONTINUE_DATA, **data, "statement": signed["statement"], "signature": signed["signature"]}


def test_a_signed_continue_holds_with_its_statement_and_fails_with_none(tmp_path):
    last = len(bundlefix.STEPS)
    proc = run_checker(build(tmp_path / "pair", steps=[*bundlefix.STEPS, _continue_step()]).root)
    assert proc.returncode == 0, proc.stdout
    assert (f"held: the 5 chain entries that carry a signature from the signer_pair entry at chain entry {bundlefix.PLACE} on are signed by the "
            "operator's signer pair (finding_rejected 1, report_signed 1, resume 1, sched 1, signer_pair 1)") in lines(proc)
    # Before the chain's signer_pair entry it is history, as any signed entry is.
    proc = run_checker(build(tmp_path / "history", steps=_steps_with(_continue_step(history=True))).root)
    assert proc.returncode == 0, proc.stdout
    assert any(line.startswith("note: 1 chain entries before the signer_pair entry") and line.endswith("(sched 1)") for line in lines(proc))
    # A signed continue as Knight wrote one before the chain kept them, with neither, fails, and so does one whose statement or
    # signature is not one: it is counted ahead as a signed entry. Failing before it, the one with neither
    # failed in the same words as the rest; now its line says it was written before Knight kept the statement.
    # Failing before it, that line asked for a new signed continue, which mends no bundle of the chain; it
    # now says what is seen, that the chain's bundles fail from here on, and that a bundle that passes needs a new
    # engagement.
    said = f"not held: {A_SIGNED_CONTINUE % last} carries no signature, and every entry of that kind is signed"
    before = (f"not held: {A_SIGNED_CONTINUE % last} holds no statement and no signature, as a signed continue Knight wrote before it kept the "
              "statement in the chain does, and every entry of that kind is signed: this chain's bundles fail this check from here on, and a "
              "new signed continue does not mend that, though it still answers the crash for knightd; for a bundle that passes, start a new "
              "engagement")
    for n, data in enumerate(({}, {"statement": "{}"}, {"signature": "ab" * 64}, {"statement": 7, "signature": "ab" * 64},
                              {"statement": "{}", "signature": ["ab" * 64]}, {"statement": "{}", "signature": None})):
        proc = run_checker(build(tmp_path / f"none{n}", steps=[*bundlefix.STEPS, ("sched", {**CONTINUE_DATA, **data})]).root)
        assert proc.returncode == 1, data
        assert failures(proc) == [before if data == {} else said], data
        assert any(line.startswith("note: this tool now checks the signatures of 5 chain entries") for line in lines(proc)), data
    # The pair's document of another kind, or another key's, is no signature of the operator's over its statement.
    for n, step in enumerate((_continue_step(signer_kind="resume"), ("sched", {**_continue_step()[1], "statement": _continue_step()[1]["statement"] + " "}))):
        proc = run_checker(build(tmp_path / f"other{n}", steps=[*bundlefix.STEPS, step]).root)
        assert failures(proc) == [f"not held: {A_SIGNED_CONTINUE % last} carries a signature that is not the operator's key's over its statement"], n


def test_a_signed_entry_whose_kind_is_no_word_is_named_as_signed_never_by_its_kind(tmp_path):
    """An entry that carries a statement and a signature,
    and whose kind is text that is no word or is no text at all, is named "the signed entry" in its line. It is never
    named by the kind as the chain wrote it, which whoever wrote the chain chose. With `or` for the `and` of the word
    check, a kind of text that is no word was printed as it is, and a kind that is no text stopped the checker."""
    last = len(bundlefix.STEPS)
    wanted = [f"not held: the signed entry at chain entry {last} carries a signature of the ed25519 key alone, and every entry from the chain's "
              "signer_pair entry on is signed by the signer pair"]
    for n, kind in enumerate(("Not A Word", "x" * 65, "ok\nnot held: forged", 7, ["resume"])):
        proc = run_checker(build(tmp_path / f"kind{n}", steps=[*bundlefix.STEPS, (kind, {"statement": "{}", "signature": "ab" * 64})]).root)
        assert proc.returncode == 1, (kind, proc.stdout)
        assert failures(proc) == wanted, (kind, failures(proc))


def test_a_signed_continue_whose_statement_is_of_another_kind_fails(tmp_path):
    last = len(bundlefix.STEPS)
    wanted = [f"not held: {A_SIGNED_CONTINUE % last} carries a statement that is not one an entry of its kind signs"]
    bends = [*OF_ITS_KIND.values(), {}, {"later": True}, {"continue": "after_pause"}, {"continue": True}, {"continue": ["after_crash"]}]
    for n, said in enumerate(bends):
        proc = run_checker(build(tmp_path / f"b{n}", steps=[*bundlefix.STEPS, _continue_step(said)]).root)
        assert proc.returncode == 1, said
        assert failures(proc) == wanted, said
    # And the continue's statement is of no other kind: in a resume or a close it fails as theirs does.
    for kind in ("resume", "engagement_closed", "finding_rejected", "finding_confirmed"):
        proc = run_checker(build(tmp_path / kind, steps=_steps_with(bundlefix.signed_step(kind, OF_ITS_SHAPE[SIGNED_CONTINUE]))).root)
        assert failures(proc) == [NOT_OF_ITS_KIND % kind], kind


def test_a_sched_entry_of_any_other_shape_carries_nothing_and_passes_as_before(tmp_path):
    others = [("sched", {"op": "continue", "client": {"kind": "operator", "pid": 7}, "presence": "terminal"}),
              ("sched", {"op": "pause", "client": {"kind": "operator", "pid": 7}, "reason": "operator", "nonce": "ab" * 16}),
              ("sched", {"op": "crash", "taken": 1, "client": {"kind": "knightd", "pid": 7}}),
              ("sched", {"op": "pause", "presence": "signed", "client": {"kind": "operator", "pid": 7}}),
              ("sched", {**CONTINUE_DATA, "op": ["continue"]}), ("sched", {**CONTINUE_DATA, "presence": "Signed"})]
    proc = run_checker(build(tmp_path / "plain", steps=[*bundlefix.STEPS, *others]).root)
    assert proc.returncode == 0, proc.stdout
    # A sched entry of another shape that carries the pair's continue document is not held as a signed continue: the
    # tool knows no document for its kind, as before.
    step = _continue_step(presence="terminal")
    proc = run_checker(build(tmp_path / "terminal", steps=[*bundlefix.STEPS, step]).root)
    assert failures(proc) == [f"not held: the sched entry at chain entry {len(bundlefix.STEPS)} carries a signature document of the signer pair, and this "
                              "tool does not know which kind of document an entry of that kind is signed as"]


# --- What a hostile bundle can make a run cost -------------------------------------------


def test_only_the_chain_may_be_large_and_every_other_file_is_held_to_a_few_mebibytes(tmp_path):
    checker = bundlefix.load_checker()
    # A page of a few mebibytes that the manifest lists with its true SHA-256: over the cap of every file but the chain.
    bundle = build(tmp_path / "page")
    _rewrite(bundle, "README.txt", b"x" * ((4 << 20) + 1))
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: README.txt is larger than the 4194304 bytes this tool reads of one file"]
    # At the cap it is read.
    _rewrite(bundle, "README.txt", b"x" * (4 << 20))
    assert run_checker(bundle.root).returncode == 0
    # The chain is the one file that grows with an engagement: one of five mebibytes is read whole.
    steps = [*bundlefix.STEPS, ("call", {"status": "done", "output": "x" * (5 << 20)})]
    proc = run_checker(build(tmp_path / "chain", steps=steps).root)
    assert proc.returncode == 0, proc.stdout[:2000]
    # And it has a cap of its own, named when a chain is over it.
    bundle = build(tmp_path / "huge")
    with open(bundle.root / bundle.chain_path, "wb") as fh:
        fh.truncate((64 << 20) + 1)  # a sparse file: its size is over the cap and it takes no room on disk
    proc = run_checker(bundle.root)
    assert failures(proc)[0] == f"not held: {bundle.chain_path} is larger than the 67108864 bytes this tool reads of one file"
    assert (checker.MAX_CHAIN, checker.MAX_FILE) == (64 << 20, 4 << 20)


def test_no_signature_in_the_chain_is_checked_once_the_manifests_signature_did_not_hold(tmp_path, capsys):
    # A chain of signed entries, one of them forged, under a manifest another key signed. Each signature check costs
    # milliseconds of plain Python, and a chain at its cap holds a couple of hundred thousand: a bundle whose manifest
    # nobody signed is not owed that work.
    forged = bundlefix.signed_step("resume", {"resume": True, "halt_entry": None}, key=_other())
    steps = [*_steps_with(forged), *[bundlefix.pair_step("resume", {"resume": True, "halt_entry": None}) for _ in range(30)]]
    bundle = build(tmp_path / "unsigned", steps=steps, manifest_key=_other())
    proc = run_checker(bundle.root)
    assert proc.returncode == 1
    assert failures(proc) == ["not held: the manifest's statement is not signed by the operator's key"]
    assert "not checked: the signatures in the chain, since the manifest's signature did not hold" in lines(proc)
    assert not any("chain entries that carry a signature" in line for line in lines(proc))
    # Counted: three signatures are checked (the manifest's, the scope's, the report's), and none of the chain's 35.
    # The manifest's ed25519 half is another key's, so its ML-DSA-65 half is never checked.
    checker = bundlefix.load_checker()
    real, real_mldsa, calls, mldsa_calls = checker.ed25519_verify, checker.mldsa65_verify, [], []

    def counting(public, message, signature):
        calls.append(1)
        return real(public, message, signature)

    def counting_mldsa(public, message, signature, context):
        mldsa_calls.append(1)
        return real_mldsa(public, message, signature, context)

    checker.ed25519_verify = counting
    checker.mldsa65_verify = counting_mldsa
    assert checker.main([str(bundle.root)]) == 1
    assert (len(calls), len(mldsa_calls)) == (3, 2)
    # With the manifest signed by the operator's key, every one of them is checked, and the forged one is named: 35
    # ed25519 halves, and the ML-DSA-65 halves of the 34 the pair signed (the forged entry is history, the ed25519 key's
    # alone). The signer_pair entry is checked once more, both halves, where the place of the chain's history is read
    # from it, so 36 and 35.
    calls.clear()
    mldsa_calls.clear()
    signed = build(tmp_path / "signed", steps=steps)
    assert checker.main([str(signed.root)]) == 1
    assert (len(calls), len(mldsa_calls)) == (3 + 36, 3 + 35)
    capsys.readouterr()
    assert failures(run_checker(signed.root)) == ["not held: the resume entry at chain entry 4 carries a signature that is not the operator's key's over its statement"]


# --- A folder that changes while it is read ----------------------------------------------


not_windows = pytest.mark.skipif(sys.platform == "win32", reason="Windows opens no file by its folder's handle")


@not_windows
def test_the_folder_handle_switch_is_on_wherever_the_platform_is_not_windows(monkeypatch):
    # A switch that is quietly off leaves the old reader in place with every test of the new one skipped, so it is held
    # here: on any platform but Windows the reader goes by the folder's handle.
    assert bundlefix.load_checker().BY_HANDLE is True
    # Python lists the functions that take a folder's handle in os.supports_dir_fd. Before Python 3.12 or so that
    # list holds os.stat and os.open and never os.lstat, though os.lstat takes the handle on every one of them (both were
    # run on a Mac's Python 3.9.6). A switch that asks for os.lstat there is off on most Pythons a client holds.
    with monkeypatch.context() as patched:
        patched.setattr(os, "supports_dir_fd", {os.stat, os.open})
        assert bundlefix.load_checker().BY_HANDLE is True
    # A platform that opens nothing by a folder's handle, as Windows: off, and the reader is the old one.
    with monkeypatch.context() as patched:
        patched.setattr(os, "supports_dir_fd", set())
        assert bundlefix.load_checker().BY_HANDLE is False


@not_windows
@pytest.mark.parametrize("moment", ["after the look", "after the open"])
def test_a_folder_swapped_for_a_link_while_a_file_is_read_leads_to_no_file_outside_the_bundle(tmp_path, monkeypatch, moment):
    # A bundle checked straight off a share its sender controls: something that can write to the folder during the run
    # swaps chain/ for a link to a folder outside, which holds a file of the chain's name. The old reader looked at
    # chain/, found a folder, and then opened the file by its path, through the link.
    checker = bundlefix.load_checker()
    bundle = build(tmp_path / "bundle")
    inside = bundle.files[bundle.chain_path]
    away = tmp_path / "away"
    away.mkdir()
    (away / f"{bundle.engagement}.jsonl").write_bytes(b"outside the bundle\n")
    real_lstat, real_open = os.lstat, os.open
    swapped = []

    def swap(path, call) -> None:
        is_folder = os.fspath(path) in ("chain", str(bundle.root / "chain"))
        if is_folder and not swapped and (call == "open" or moment == "after the look"):
            swapped.append(call)
            (bundle.root / "chain").rename(tmp_path / "chain-moved")
            (bundle.root / "chain").symlink_to(away, target_is_directory=True)

    def lstat(path, *args, **kwargs):
        looked = real_lstat(path, *args, **kwargs)
        swap(path, "lstat")
        return looked

    def open_(path, *args, **kwargs):
        fd = real_open(path, *args, **kwargs)
        swap(path, "open")
        return fd

    with monkeypatch.context() as patched:
        patched.setattr(os, "lstat", lstat)
        patched.setattr(os, "open", open_)
        try:
            got = checker.read_file(str(bundle.root), bundle.chain_path, 64 << 20)
        except checker.Refused as exc:
            got = str(exc).replace(checker.STAYS, "")  # the mark the writer reads and never writes
    # The swap happened: the reader looked at the folder and opened it by its handle. (Windows has no such handles, and
    # there the reader is the old one; this test is of every other platform.)
    assert checker.BY_HANDLE
    assert swapped == (["lstat"] if moment == "after the look" else ["open"])
    if moment == "after the look":
        # The link is refused where the folder is opened: a link is no folder of the bundle.
        assert got == f"{bundle.chain_path} is not in the bundle"
    else:
        # The folder was opened before the swap, so the file read is the one in the folder the bundle held.
        assert got == inside


@pytest.mark.parametrize("by_handle", [True, False])
def test_the_reader_refuses_the_same_things_with_a_folders_handle_and_without(tmp_path, by_handle):
    # Where the platform has no way to open a file by its folder's handle, the reader is the one it was. Both ways are
    # held to the same answers here.
    checker = bundlefix.load_checker()
    if by_handle and sys.platform == "win32":
        pytest.skip("Windows opens no file by its folder's handle")
    assert checker.BY_HANDLE or sys.platform == "win32"
    checker.BY_HANDLE = by_handle
    bundle = build(tmp_path / "bundle")
    root = str(bundle.root)
    assert checker.read_file(root, "notes.yaml") == bundle.files["notes.yaml"]
    assert checker.read_file(root, bundle.chain_path) == bundle.files[bundle.chain_path]
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "scope.yaml").write_bytes(b"outside")
    (bundle.root / "notes.yaml").unlink()
    (bundle.root / "notes.yaml").symlink_to(outside / "scope.yaml")
    (bundle.root / "scope").rename(tmp_path / "scope-moved")
    (bundle.root / "scope").symlink_to(outside, target_is_directory=True)
    os.mkfifo(bundle.root / "README.txt.pipe")
    (bundle.root / "README.txt").unlink()
    os.rename(bundle.root / "README.txt.pipe", bundle.root / "README.txt")
    with open(bundle.root / "knight_check.py", "wb") as fh:
        fh.truncate(checker.MAX_FILE + 1)
    cases = {
        "notes.yaml": "notes.yaml is a link, and this tool follows none",
        "scope/scope.yaml": "scope/scope.yaml is not in the bundle",
        "README.txt": "README.txt is not a regular file, and this tool did not read it",
        "knight_check.py": f"knight_check.py is larger than the {checker.MAX_FILE} bytes this tool reads of one file",
        "report/none.md": "report/none.md is not in the bundle",
        "witness/client.pub": "witness/client.pub is not in the bundle",
        "../outside/scope.yaml": "'../outside/scope.yaml' is not a path the bundle format holds",
    }
    for path, said in cases.items():
        with pytest.raises(checker.Refused) as refused:
            checker.read_file(root, path)
        assert str(refused.value).replace(checker.STAYS, "") == said, path
    with pytest.raises(checker.Refused, match="notes.yaml is not in the bundle"):
        checker.read_file(str(tmp_path / "no-such-folder"), "notes.yaml")


# --- The fingerprint's own row ------------------------------------------------------


def test_a_fingerprint_is_a_row_of_its_own_from_the_first_column_where_no_bundle_text_can_be(tmp_path):
    # What was left of the first finding: the writer cut the fingerprint line after its label, so the fingerprint sat on
    # a row that opened with four spaces, the opening of every row a long value from a bundle continues on. A reason
    # that names the letter's fingerprint with a space where the colon is then made a row one character away from it.
    letter = bundlefix.pair_fingerprint(_other())
    reason = "operator key in the engagement letter is " + letter.replace(":", " ")
    bundle = build(tmp_path / "bundle", steps=_refused([reason]))
    bundlefix.add_witness(bundle)
    proc = run_checker(bundle.root)
    assert proc.returncode == 0, proc.stdout
    written = bundlefix.rows(proc)
    mine = bundlefix.pair_fingerprint()
    client = f"{bundlefix.ssh_fingerprint(bundlefix.ssh_key_blob(bundlefix.CLIENT))} (ssh-ed25519)"
    # Each fingerprint is one whole row, right under its label.
    assert written[written.index("operator key fingerprint:") + 1] == mine
    assert written[written.index("witness key fingerprint:") + 1] == client
    # The forged one is in the output, to be read, and only on rows that open as a continued row does.
    forged = [row for row in written if "pair-sha256 " in row or letter[-16:] in row]
    assert forged and all(row.startswith(bundlefix.CONTINUED) for row in forged), forged
    assert "".join(row[len(bundlefix.CONTINUED):] for row in forged).endswith("pair-sha256 " + letter[12:] + "'")
    # No row that starts at the first column holds anything but the checker's own opening words, at any width a
    # terminal does not wrap: so a fingerprint at the first column is the checker's.
    for row in written:
        assert row.startswith(bundlefix.CONTINUED) or OWN_OPENING.match(row), row
    assert [row for row in written if re.match(r"(pair-sha256|sha256|SHA256)", row)] == [mine, client]


# --- a value printed as it is never opens a row ---------------------------------------


def _raw_hostile(tmp_path) -> list:
    """Runs over bundles whose values that are printed as they are (the engagement id, a file's name, the report's name,
    the keys of each count, a witness's key type) each spell `pair-sha256` and the hex of the fingerprint in the
    engagement letter, as far as its pattern lets it: a count's key, a plain word, spells `pair_sha256_`."""
    digits = bundlefix.pair_fingerprint(_other())[12:]
    word = "pair_sha256_" + digits[:52]
    steps = [("evidence_key", {"custody": "file"}), ("call", {"status": word}), ("call", {"status": "refused", "reasons": ["no"]}),
             ("sched", {"op": "refuse", "reason": word, "count": 1}), ("finding_replayed", {"result": word})]
    # The engagement id, which is in the second line of every run and in the chain's file name.
    named = build(tmp_path / "engagement", steps=steps, engagement="pair-sha256." + digits)
    (named.root / ("pair-sha256." + digits)).write_bytes(b"x")
    (named.root / named.chain_path).unlink()
    # The report's name, in the lines that say its signature file is missing, and a key type no tool knows.
    report = build(tmp_path / "report", steps=steps)
    was = report.report
    report.report = "report/pair-sha256." + digits + ".md"
    for end in ("", ".sig.json"):
        report.files[report.report + end] = report.files.pop(was + end)
        (report.root / (was + end)).unlink()
    report.relist()
    report.write()
    (report.root / (report.report + ".sig.json")).unlink()
    kind = ("pair-sha256." + digits[:52]).encode()
    blob = bundlefix.ssh_string(kind) + bundlefix.ssh_string(b"k" * 32)
    bundlefix.add_witness(report, public=kind + b" " + base64.b64encode(blob) + b"\n", key_blob=blob, sig_type=kind)
    return [run_checker(named.root), run_checker(report.root), run_checker(build(tmp_path / "counts", steps=steps).root)]


def test_a_value_printed_as_it_is_never_opens_a_row_and_never_spells_a_fingerprint(tmp_path):
    digits = bundlefix.pair_fingerprint(_other())[12:]
    mine = bundlefix.pair_fingerprint()
    outputs = _raw_hostile(tmp_path)
    said = "\n".join("\n".join(lines(proc)) for proc in outputs)
    # Each hostile value is printed, so the run did reach the line that names it.
    for words in ("engagement: pair-sha256.", "held: pair-sha256.", "held: chain/pair-sha256.", "held: report/pair-sha256.", "of type pair-sha256.",
                  "(pair_sha256_", "calls (pair_sha256_"):
        assert words in said, words
    for proc in outputs:
        written = bundlefix.rows(proc)
        assert max(len(row) for row in written) <= 76
        for row in written:
            # A row opens with the checker's own words, or is a continued row whose first word is the checker's too.
            assert row.startswith(bundlefix.CONTINUED) or OWN_OPENING.match(row), row
            assert row == mine or re.match(r" *((chain|report)/)?[(']?(pair.)?sha256", row) is None, row
            # No value printed as it is holds more than 48 characters, so none holds a fingerprint's 64.
            assert digits[:48] not in row, row
        for width in WIDTHS:
            shown = _terminal_rows(proc, width)
            assert [row for row in shown if row.lstrip(" ").startswith(("pair-sha256:", "sha256:", "SHA256:"))] == [mine[:width]], width
            if width >= 76:
                assert shown == written
    # A value over the length shown says so in fixed words, on the row of the words before it.
    first = bundlefix.rows(outputs[0])
    assert first[1] == "engagement: pair-sha256." + digits[:36] + " (cut)"
    assert f"not held: pair-sha256.{digits[:36]} (cut) is in the bundle and the manifest does not list it" in lines(outputs[0])


def test_the_writer_never_cuts_a_line_before_a_value_marked_to_stay_on_its_row(capsys):
    checker = bundlefix.load_checker()
    assert checker.MAX_PLAIN == 48
    assert checker.plain("short") == checker.STAYS + "short"
    assert checker.plain("x" * 49) == checker.STAYS + "x" * 48 + " " + checker.STAYS + "(cut)"
    out = checker.Output()
    # The mark is never written, and a line with marks reads as the same line without them.
    out.say("engagement: " + checker.plain("abc"))
    assert capsys.readouterr().out == "engagement: abc\n"
    # Without the mark the writer cuts before the long word, which then opens a row. With it the word before the value
    # goes to the next row too.
    filler = "a " * 30
    out.say(filler + "label: " + "v" * 40)
    assert capsys.readouterr().out.split("\n")[1] == bundlefix.CONTINUED + "v" * 40
    out.say(filler + "label: " + checker.plain("v" * 60) + " and more words")
    written = capsys.readouterr().out.split("\n")[:-1]
    assert written[1] == bundlefix.CONTINUED + "label: " + "v" * 48 + " (cut) and more "
    assert bundlefix.joined(written) == [filler + "label: " + "v" * 48 + " (cut) and more words"]
    # A value from the bundle that holds the mark's own character does not get to use it: it is escaped like any other.
    assert checker.STAYS not in checker.shown("a " + checker.STAYS + "b") and "\\x1f" in checker.shown("a " + checker.STAYS + "b")


# --- a long run says so, and a stopped one ends in words ------------------------------

SIGNATURES_NEXT = ("note: this tool now checks the signatures of %d chain entries, about 8 thousandths of a second each for one the signer pair "
                   "signed, both halves, and about 4 for one from before the pair. Until a line below says they held, it is still at work")


def test_the_checker_says_how_many_signatures_it_is_about_to_check(tmp_path, monkeypatch):
    # A chain at its cap holds some 166,000 signed entries, about twenty minutes of plain Python for both halves of the
    # pair. Without this line the screen held the fingerprints and a run of held lines above a cursor that did not move.
    out = lines(run_checker(build(tmp_path / "bundle").root))
    at = out.index(SIGNATURES_NEXT % 4)
    assert out[at + 1].startswith(f"held: the 4 chain entries that carry a signature from the signer_pair entry at chain entry {bundlefix.PLACE} on")
    # An entry of a kind Knight always signs is counted though it carries no signature: it is looked at, and fails.
    bare = build(tmp_path / "bare", steps=_steps_with(("resume", {"operator": "operator-1"})))
    assert SIGNATURES_NEXT % 5 in lines(run_checker(bare.root))
    # The line is on the screen before the work starts: the writer hands every line to the terminal as it is written.
    checker = bundlefix.load_checker()
    calls: list[str] = []

    class Recorder:
        def write(self, text: str) -> None:
            calls.append("write")

        def flush(self) -> None:
            calls.append("flush")

    with monkeypatch.context() as patched:
        patched.setattr(sys, "stdout", Recorder())
        checker.Output().say("one line")
        checker.Output().say("a line " * 30)
    assert calls == ["write", "flush", "write", "flush"]


def test_a_run_the_reader_stops_ends_in_words_and_the_not_held_sentence(tmp_path, capsys):
    checker = bundlefix.load_checker()
    steps = [*bundlefix.STEPS, *[bundlefix.pair_step("resume", {"resume": True, "halt_entry": None}) for _ in range(20)]]
    bundle = build(tmp_path / "bundle", steps=steps)
    real, calls = checker.ed25519_verify, []

    def stopped_at_the_tenth(public, message, signature):
        calls.append(1)
        if len(calls) == 10:
            raise KeyboardInterrupt  # what Python raises in the running code when the reader presses the interrupt key
        return real(public, message, signature)

    checker.ed25519_verify = stopped_at_the_tenth
    assert checker.main([str(bundle.root)]) == 1
    out = bundlefix.joined(capsys.readouterr().out.split("\n")[:-1])
    assert SIGNATURES_NEXT % 24 in out
    assert [line for line in out if line.startswith("not held: ")] == ["not held: this tool was stopped before it finished, so the rest was not checked"]
    # No line says the chain's signatures held, and the run ends as every run does: the list, then the sentence.
    assert not any("chain entries that carry a signature" in line and line.startswith("held: ") for line in out)
    assert out[-len(CANNOT_CHECK) - 2:-1] == ["This tool cannot check:", *CANNOT_CHECK] and out[-1] == not_held(1)


# --- the rows a bundle can make the run print -----------------------------------------


def test_the_escaped_form_of_a_value_is_cut_to_the_length_its_plain_form_is():
    checker = bundlefix.load_checker()
    mark = " (cut at 200 characters)"
    # A character outside the basic plane is written as ten, and a colon as four. The old cut counted the characters of
    # the value, so one value of 200 such characters was shown as 2,000.
    for value in ("\U0001f600" * 200, ":" * 200, "\x1b" * 100, "\\" * 150, "a" * 201):
        said = checker.shown(value)
        assert said.endswith(mark) and len(said) <= 200 + 2 + len(mark), (len(said), value[:3])
    # A value whose written form is 200 characters or fewer is whole and carries no mark.
    assert checker.shown("a" * 200) == "'" + "a" * 200 + "'"
    assert checker.shown(":" * 50) == "'" + "\\x3a" * 50 + "'"


def test_no_bundle_can_make_the_run_print_more_than_a_fixed_number_of_rows(tmp_path):
    cap = 60
    # Thirty refused calls, each with more reasons than are shown, each reason as long in its written form as a
    # reason can be made. The old run printed some 4,400 rows of them after the fingerprints.
    reasons = ["\U0001f600" * 300 + f" {n}" for n in range(12)]
    steps = [("evidence_key", {"custody": "file"}), *[("call", {"status": "refused", "reasons": reasons}) for _ in range(30)]]
    hostile = run_checker(build(tmp_path / "hostile", steps=steps).root)
    plain = run_checker(build(tmp_path / "plain", steps=[("evidence_key", {"custody": "file"}), ("call", {"status": "refused", "reasons": ["no"]})]).root)
    assert hostile.returncode == 0 and plain.returncode == 0, hostile.stdout[:2000]
    written = bundlefix.rows(hostile)
    # The refused calls take at most a fixed number of rows, then one line counts the calls not named.
    out = lines(hostile)
    named = [line for line in out if line.startswith("- refused call at entry ")]
    block = written[written.index("- calls: 30 (refused 30)") + 1:written.index("- refused submissions: 0")]
    assert 1 <= len(named) < 20 and out[out.index(named[-1]) + 1] == f"- and {30 - len(named)} more refused calls"
    assert len(block) <= cap + 1
    # So the whole run is longer than a plain bundle's by no more than that.
    assert len(written) <= len(bundlefix.rows(plain)) + cap + 1
    # Refused calls with short reasons are all named, up to the number of calls one count names.
    short = [("evidence_key", {}), *[("call", {"status": "refused", "reasons": [f"reason {n}", "and one more"]}) for n in range(20)]]
    out = lines(run_checker(build(tmp_path / "short", steps=short).root))
    assert sum(1 for line in out if line.startswith("- refused call at entry ")) == 20 and not any("more refused calls" in line for line in out)
    assert bundlefix.load_checker().MAX_ROWS == cap


# --- the checker's own file, when it cannot be read -----------------------------------

OWN_FILE_NOT_READ = "note: this tool could not read its own file, so it did not compare the copy of it in this bundle with the file being run"


def test_the_checker_says_when_it_cannot_read_its_own_file(tmp_path, capsys):
    # The line that says the bundle's copy is another file needs the bytes of the file being run. Where they cannot be
    # read, the compare was skipped without a word, so a reader could take the silence for "the same".
    bundle = build(tmp_path / "bundle")
    _rewrite(bundle, "knight_check.py", CHECKER.read_bytes() + b"# one more line\n")

    def said(checker) -> list[str]:
        assert checker.main([str(bundle.root)]) == 0
        out = bundlefix.joined(capsys.readouterr().out.split("\n")[:-1])
        assert out[-1] == HELD
        return [line for line in out if line.startswith("note: ") and "signatures" not in line]

    # Read: the copy is another file, and that is what is said.
    assert said(bundlefix.load_checker()) == [NOT_THE_FILE_RUN]
    # A file that is gone, one larger than this tool reads, and a Python that gives the file no name: one fixed line.
    gone = bundlefix.load_checker()
    gone.__file__ = str(tmp_path / "gone.py")
    assert said(gone) == [OWN_FILE_NOT_READ]
    large = bundlefix.load_checker()
    with open(tmp_path / "large.py", "wb") as fh:
        fh.truncate(large.MAX_FILE + 1)
    large.__file__ = str(tmp_path / "large.py")
    assert said(large) == [OWN_FILE_NOT_READ]
    unnamed = bundlefix.load_checker()
    del unnamed.__file__
    assert said(unnamed) == [OWN_FILE_NOT_READ]


# --- two values left that could open a row -------------------------------------


def test_the_reports_signature_file_is_named_cut_wherever_it_is_named(tmp_path):
    # The second place that reads the report's signature file. It cannot refuse today, since the first place read the
    # same bytes; if it ever does, the file's name is not printed whole and does not open a row.
    checker = bundlefix.load_checker()
    manifest = checker.read_manifest(str(build(tmp_path / "bundle").root))
    manifest.report = "report/" + "s" * 200 + ".md"
    files = {manifest.report: b"x", manifest.report + ".sig.json": b"{not json"}
    header = {"at": ("1", "ab" * 32), "tier": ("full", "knight.report/5"), "hashes": ("ab" * 32, "cd" * 32)}
    with pytest.raises(checker.Refused) as refused:
        checker.check_report_entries(manifest, files, header, [], checker.Output())
    assert str(refused.value) == checker.plain(manifest.report + ".sig.json") + " is not JSON in UTF-8"
    assert "s" * 49 not in str(refused.value)


def test_a_hash_the_checker_computed_never_opens_a_row(tmp_path):
    # The chain's head hash is 64 hexadecimal characters, the length of a fingerprint's. Nobody can choose it, and it
    # still stays on a row with the checker's word before it, so that no row at all opens with 64 of them.
    bundle = build(tmp_path / "bundle")
    moved = build(tmp_path / "moved")
    moved.manifest["head"]["hash"] = "ab" * 32
    moved.write_manifest()
    for proc in (run_checker(bundle.root), run_checker(moved.root)):
        written = bundlefix.rows(proc)
        assert sum(1 for row in written if re.search(r"hash [0-9a-f]{64}", row)) >= 1
        for row in written:
            assert re.match(r" *[0-9a-f]{64}", row) is None, row
