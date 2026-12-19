"""scripts/check_repo.py keeps Go source inside wrapper/ and naabu/, and holds the in-image wrapper to the standard library.

Go is in Knight's own code only as the in-image wrapper (wrapper/), and as the module file naabu's image builds
from (naabu/). check_go_sources reads the files git tracks and fails a `.go` file outside those two folders, a
`go.mod` anywhere but at the top of one of them, a wrapper/go.mod that lists a requirement or a toolchain line,
and a wrapper source that imports "C", which would make the binary depend on cgo.
"""

from pathlib import Path

import gitrepo

REPO = Path(__file__).resolve().parents[1]
GOOD_MOD = "module knight/wrapper\n\ngo 1.27\n"
GOOD_GO = 'package frames\n\nimport (\n\t"io"\n)\n\nvar _ io.Reader\n'


def load():
    import importlib.util

    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def checked(root: Path, files: dict[str, str], untracked: dict[str, str] | None = None) -> list[str]:
    """check_go_sources over a git tree holding `files`, staged, and `untracked`, written but never staged."""
    mod = load()
    mod.ROOT = root
    gitrepo.init(root)
    for name, text in {**files, **(untracked or {})}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    gitrepo.stage(root, *files)
    errors: list[str] = []
    mod.check_go_sources(errors)
    return errors


def base(**extra: str) -> dict[str, str]:
    files = {"wrapper/go.mod": GOOD_MOD, "wrapper/frames/frames.go": GOOD_GO, "naabu/go.mod": "module knight/naabu\n\ngo 1.27\n\nrequire example.com/x v1.0.0\n",
             "naabu/go.sum": "example.com/x v1.0.0 h1:AAAA=\n"}
    files.update({k.replace("__", "/"): v for k, v in extra.items()})
    return files


def test_the_wrapper_and_naabu_modules_pass(tmp_path):
    assert checked(tmp_path, base(**{"naabu__tools.go": "package naabu\n"})) == []


def test_a_go_file_outside_wrapper_fails(tmp_path):
    errors = checked(tmp_path, base(**{"src__knight__helper.go": "package helper\n", "wrapperx__main.go": "package main\n"}),
                     untracked={"scratch/loose.go": "package loose\n"})
    assert len(errors) == 2, errors
    assert errors[0].startswith("src/knight/helper.go: a Go source file outside wrapper/ and naabu/"), errors
    assert errors[1].startswith("wrapperx/main.go: a Go source file outside wrapper/ and naabu/"), errors


def test_a_tracked_go_mod_in_another_folder_fails(tmp_path):
    errors = checked(tmp_path, base(**{"go.mod": "module knight\n", "tools__go.mod": "module knight/tools\n",
                                       "wrapper__inner__go.mod": "module knight/wrapper/inner\n"}))
    assert [e.split(":", 1)[0] for e in errors] == ["go.mod", "tools/go.mod", "wrapper/inner/go.mod"], errors
    assert all("a Go module file outside wrapper/go.mod, wcvs/go.mod and naabu/go.mod" in e for e in errors), errors


def test_the_cache_scanner_module_file_passes_and_no_go_source_beside_it(tmp_path):
    # wcvs/ builds the Web Cache Vulnerability Scanner from source as naabu/ builds
    # naabu, so wcvs/go.mod and go.sum may be tracked. The folder holds a module file alone: Go source there still
    # fails, so no Go of Knight's own lands beside it. Failed before the fix: wcvs/go.mod was refused.
    mod = "module knight/wcvs\n\ngo 1.27.3\n\ntool example.com/scanner\n\nrequire example.com/scanner v0.0.0-20250824140513-dcbff2215b7a\n"
    assert checked(tmp_path / "ok", base(**{"wcvs__go.mod": mod, "wcvs__go.sum": "example.com/scanner v0.0.0 h1:AAAA=\n"})) == []
    errors = checked(tmp_path / "source", base(**{"wcvs__go.mod": mod, "wcvs__main.go": "package main\n"}))
    assert len(errors) == 1 and errors[0].startswith("wcvs/main.go: a Go source file outside wrapper/ and naabu/"), errors
    errors = checked(tmp_path / "nested", base(**{"wcvs__inner__go.mod": "module knight/wcvs/inner\n"}))
    assert len(errors) == 1 and errors[0].startswith("wcvs/inner/go.mod: a Go module file outside"), errors


def test_a_wrapper_requirement_fails(tmp_path):
    one = GOOD_MOD + "\nrequire golang.org/x/sys v0.1.0\n"
    block = GOOD_MOD + "\nrequire (\n\tgolang.org/x/sys v0.1.0 // indirect\n)\n"
    toolchain = GOOD_MOD + "\ntoolchain go1.27.3\n"
    commented = GOOD_MOD + "\n// require golang.org/x/sys v0.1.0 is never added here\n"
    for name, text, line in (("one", one, 5), ("block", block, 5), ("toolchain", toolchain, 5)):
        errors = checked(tmp_path / name, base(**{"wrapper__go.mod": text}))
        assert len(errors) == 1 and errors[0].startswith(f"wrapper/go.mod:{line}: "), (text, errors)
        assert "standard library only" in errors[0], errors
    assert checked(tmp_path / "commented", base(**{"wrapper__go.mod": commented})) == []


def test_a_cgo_import_in_the_wrapper_fails(tmp_path):
    single = 'package supervise\n\n// #include <unistd.h>\nimport "C"\n'
    grouped = 'package supervise\n\nimport (\n\t"os"\n\tC "C"\n)\n'
    raw = "package supervise\n\nimport `C`\n"
    named_c = 'package supervise\n\nimport (\n\tC "crypto/sha256"\n)\n\nvar s = "C"\n'
    errors = checked(tmp_path, base(**{"wrapper__supervise__a.go": single, "wrapper__supervise__b.go": grouped,
                                       "wrapper__supervise__c.go": raw, "wrapper__supervise__d.go": named_c}))
    assert [e.split(": ", 1)[0] for e in errors] == ["wrapper/supervise/a.go:4", "wrapper/supervise/b.go:5",
                                                    "wrapper/supervise/c.go:3"], errors
    assert all("imports \"C\"" in e for e in errors), errors


def test_a_cgo_import_on_one_line_or_behind_a_comment_fails(tmp_path):
    """The forms Go's parser reads as an import of "C" that a line based match misses."""
    forms = {
        "a": 'package supervise\n\nimport ("C")\n',
        "b": 'package supervise\n\nimport ("fmt"; "C")\n\nvar _ = fmt.Sprint\n',
        "c": 'package supervise\n\nimport "fmt"; import "C"\n\nvar _ = fmt.Sprint\n',
        "d": 'package supervise\n\nimport /* x */ "C"\n',
        "e": 'package supervise\n\nimport (\n\t"os" /* ) */\n\t"C"\n)\n',
        "f": 'package supervise\n\nimport /* a */ /* b */ "C"\n',
        "g": 'package supervise\n\nimport _ "C"\n',
    }
    errors = checked(tmp_path, base(**{f"wrapper__supervise__{k}.go": v for k, v in forms.items()}))
    assert [e.split(": ", 1)[0] for e in errors] == ["wrapper/supervise/a.go:3", "wrapper/supervise/b.go:3",
                                                    "wrapper/supervise/c.go:3", "wrapper/supervise/d.go:3",
                                                    "wrapper/supervise/e.go:5", "wrapper/supervise/f.go:3",
                                                    "wrapper/supervise/g.go:3"], errors
    assert all("imports \"C\"" in e for e in errors), errors


def test_a_c_that_is_no_import_passes(tmp_path):
    commented = 'package supervise\n\n// import "C"\n/*\nimport "C"\n*/\nimport "os"\n\nvar _ = os.Args\n'
    quoted = 'package supervise\n\nvar s = `\nimport "C"\n`\nvar r = \'"\'\nvar t = "import \\"C\\""\n'
    assert checked(tmp_path, base(**{"wrapper__supervise__a.go": commented, "wrapper__supervise__b.go": quoted})) == []


def test_the_repository_keeps_go_inside_its_two_folders():
    mod = load()
    errors: list[str] = []
    mod.check_go_sources(errors)
    assert errors == []
