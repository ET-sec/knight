"""scripts/check_repo.py reads only the files git tracks (scripts/tracked.py).

A build, an install or an editor leaves copies and stray files in the working
tree: `pip install .` copies the lab, the profiles and the configs into
build/lib/knight/_resources, and a Mac drops a .DS_Store into any folder it
opens. None of them is part of the repository, so no check may read them, and
a link to one is broken for anyone who clones the repository.
"""

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import childenv
import gitrepo

REPO = Path(__file__).resolve().parents[1]


def load(name="check_repo"):
    sys.path.insert(0, str(REPO / "scripts"))
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", REPO / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def repo(root: Path, files: dict[str, str], ignored: dict[str, str] | None = None) -> Path:
    """A git tree holding `files`, staged, and `ignored`, written but kept out by its .gitignore."""
    gitrepo.init(root)
    (root / ".gitignore").write_text("build/\nsrc/knight/_resources/\n")
    for name, text in {**files, **(ignored or {})}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    gitrepo.stage(root, ".gitignore", *files)
    return root


def checker(monkeypatch, root: Path):
    mod = load()
    monkeypatch.setattr(mod, "ROOT", root)
    monkeypatch.setattr(mod, "DIAGRAMS", root / "docs" / "diagrams")
    monkeypatch.setattr(mod, "AUTHORIZATION_DATA", root / "config" / "authorization")
    return mod


# Each test below failed before its fix.


def test_a_gitignored_copy_of_a_readme_is_not_link_checked(tmp_path, monkeypatch):
    # The build copy of lab/lure/README.md sits two folders deeper than the docs it links to, so its links break.
    readme = "# lure\n\nSee [decision 0016](../../docs/decisions/0016-injection-suite.md).\n\nAnd [a gone page](gone.md).\n"
    root = repo(tmp_path / "repo",
                {"lab/lure/README.md": readme, "docs/decisions/0016-injection-suite.md": "# 0016\n"},
                {"build/lib/knight/_resources/lab/lure/README.md": readme})
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_links(errors)
    assert errors == ["lab/lure/README.md:5: broken link 'gone.md'"]


def test_the_docker_call_check_reads_no_gitignored_copy(tmp_path, monkeypatch):
    body = 'import subprocess\nsubprocess.run(["docker", "ps"])\n'
    root = repo(tmp_path / "repo", {"src/knight/stray.py": body}, {"src/knight/_resources/copy.py": body})
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_docker_calls(errors)
    assert errors == ["src/knight/stray.py:2: runs docker outside src/knight/daemons.py; build the command with a Daemon "
                      "so the daemon is named (docs/research/06-build-review.md)"]


def test_an_untracked_file_beside_the_authorization_data_is_not_read(tmp_path, monkeypatch):
    root = gitrepo.init(tmp_path / "repo")
    shutil.copytree(REPO / "config" / "authorization", root / "config" / "authorization")
    shutil.copytree(REPO / "catalog", root / "catalog")
    gitrepo.stage(root, "config", "catalog")
    (root / "config" / "authorization" / ".DS_Store").write_bytes(b"\0\0\0\1Bud1")
    mod = checker(monkeypatch, root)
    errors, warnings = [], []
    mod.check_authorization_data(errors, warnings, False)
    assert errors == []


def test_a_link_to_a_gitignored_file_is_broken(tmp_path, monkeypatch):
    root = repo(tmp_path / "repo", {"README.md": "Read [the notes](build/notes.md).\n"}, {"build/notes.md": "# notes\n"})
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_links(errors)
    assert errors == ["README.md:1: broken link 'build/notes.md'"]


def test_an_ignored_markdown_file_is_never_writing_checked(tmp_path, monkeypatch):
    dash = "A line with an em dash \u2014 here.\n"
    root = repo(tmp_path / "repo", {"docs/a.md": dash}, {"build/b.md": dash})
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_writing(errors)
    assert errors == ["docs/a.md:1: em or en dash"]


def test_a_lane_view_git_does_not_track_is_missing_even_when_it_matches_the_generator(tmp_path, monkeypatch):
    root = gitrepo.init(tmp_path / "repo")
    (root / "scripts").mkdir()
    shutil.copy(REPO / "scripts" / "make_lane_views.py", root / "scripts" / "make_lane_views.py")
    (root / "docs" / "diagrams" / "src").mkdir(parents=True)
    env = {**os.environ, **childenv.child_env(os.environ["KNIGHT_HOME"])}
    subprocess.run([sys.executable, str(root / "scripts" / "make_lane_views.py")], check=True, timeout=60, env=env)
    views = sorted(p.name for p in (root / "docs" / "diagrams" / "src").glob("*.html"))
    assert "10-lane-scout.html" in views
    # Every view on disk matches the generator; one of them was never added.
    gitrepo.stage(root, "scripts", *(f"docs/diagrams/src/{v}" for v in views if v != "10-lane-scout.html"))
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_lane_views(errors)
    assert errors == ["diagrams: src/10-lane-scout.html is not tracked; run scripts/make_lane_views.py and git add it"]
    # A tracked view that drifts from the generator is still reported as different.
    with (root / "docs" / "diagrams" / "src" / "11-lane-web.html").open("a") as f:
        f.write("<!-- edited by hand -->\n")
    errors = []
    mod.check_lane_views(errors)
    assert errors == ["diagrams: src/10-lane-scout.html is not tracked; run scripts/make_lane_views.py and git add it",
                      "diagrams: src/11-lane-web.html differs from scripts/make_lane_views.py output; run it"]


def test_a_tracked_symlink_to_a_file_outside_the_repository_is_never_read(tmp_path, monkeypatch):
    outside = tmp_path / "outside.md"
    outside.write_text("A line with an em dash \u2014 here.\n")
    root = repo(tmp_path / "repo", {"README.md": "Read [x](docs/x.md) and [y](docs/y.md).\n", "docs/a.md": "# a\n"})
    (root / "docs" / "x.md").symlink_to(outside)
    (root / "docs" / "y.md").symlink_to("a.md")
    gitrepo.stage(root, "docs/x.md", "docs/y.md")
    # A link that stays inside the repository and names a tracked file is kept.
    assert load("tracked").files(root) == (".gitignore", "README.md", "docs/a.md", "docs/y.md")
    mod = checker(monkeypatch, root)
    errors = []
    mod.check_writing(errors)
    mod.check_links(errors)
    assert errors == ["README.md:1: broken link 'docs/x.md'"]


def test_the_checks_refuse_to_run_where_git_cannot_list_files(tmp_path, monkeypatch, capsys):
    tracked = load("tracked")
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "README.md").write_text("# plain\n")
    # A folder git knows nothing about, even with the shell's GIT_DIR naming another repository.
    other = repo(tmp_path / "other", {"README.md": "# other\n"})
    monkeypatch.setenv("GIT_DIR", str(other / ".git"))
    for root in (plain, other / "docs"):
        root.mkdir(exist_ok=True)
        try:
            tracked.files(root)
        except tracked.TrackedError as exc:
            assert "the repo checks read only files git tracks" in str(exc)
        else:
            raise AssertionError(f"tracked.files listed {root}, which is not the top of a git repository")
    mod = checker(monkeypatch, plain)
    monkeypatch.setattr(sys, "argv", ["check_repo.py"])
    assert mod.main() == 1
    out = capsys.readouterr().out
    assert out.startswith("error: git ") and "the repo checks read only files git tracks" in out


# Each test below pins behavior this slice must keep.


def test_a_link_to_a_folder_holding_a_tracked_file_passes():
    # README.md, LIMITATIONS.md and others link to folders, such as docs/decisions/; each holds tracked files.
    mod = load()
    folders = []
    for path in sorted(REPO.glob("*.md")) + sorted((REPO / "docs").glob("*.md")):
        for n, line in mod.prose_lines(path):
            for target, _ in mod.LINK.findall(line):
                if not mod.re.match(r"^[a-z]+:", target) and (path.parent / target).resolve().is_dir():
                    folders.append(f"{path.relative_to(REPO)}:{n}")
    assert len(folders) >= 5
    errors = []
    mod.check_links(errors)
    assert errors == []


def test_importing_check_repo_runs_no_git(monkeypatch):
    # tests/test_osint.py and tests/test_advisor_eval.py import check_repo for one function each.
    def refuse(*args, **kwargs):
        raise AssertionError(f"importing check_repo ran {args[0] if args else kwargs.get('args')}")

    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    mod = load()
    assert callable(mod.check_links)
