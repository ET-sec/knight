"""scripts/check_repo.py holds every file writer in src/knight to the data map, src/knight/datamap.py.

`check_data_map` walks the syntax tree of every tracked module under src/knight and finds each call that writes a file:
the write primitives of src/knight/paths.py, the Path methods that write (by attribute name, on any receiver), opens
whose mode or flags write, and the os, shutil, sqlite3, tempfile, tarfile, logging, gzip and zipfile calls that write.
Each write is named by its site, the module and the qualified name of the function it is in. A site in no row fails, a
site in two rows fails, a row site that no longer writes fails, and a row with an empty field, a class outside A to F,
or a `none` cap or `kept` lifetime on class A, C or D with no gap fails. The bodies of the paths.py primitives are not
sites; their callers are.

Each case runs on a fixture tree with a data map of its own: the real src/knight/datamap.py with its table assigned
again below it, since the check reads the last assignment of the table.
"""

import importlib.util
import sys
from pathlib import Path

import gitrepo
import pytest

REPO = Path(__file__).resolve().parents[1]
DATA_MAP = "src/knight/datamap.py"
UNLISTED = ("{qual} writes a file ({form}) and no row of src/knight/datamap.py lists it; add ('{module}', '{qual}') to the"
            " sites of the row for the file it writes, or a new row")
STALE = "row {id} lists ('{module}', '{qual}'), which writes no file; follow the rename or take the site out of the row"
TWICE = "rows {a} and {b} both list ('{module}', '{qual}'); a write site belongs to one row"
NO_GAP = ("row {id} is class {cls} with cap {cap!r} and lifetime {lifetime!r} and names no gap; name the data method gap"
          " or the docs/engineering/known-gaps.md entry it falls under")
EMPTY = "row {id} has an empty or missing {field}"
CLASS = "row {id} has class {cls!r}; the classes are A to F"
MODULE = "src/knight/m.py"


def load():
    sys.path.insert(0, str(REPO / "scripts"))
    spec = importlib.util.spec_from_file_location("check_repo_datamap_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def row(id="r", cls="D", where="H/x", holds="fixed words", cap="paths.MAX", lifetime="removed at close", gap="",
        sites=((MODULE, "f"),)) -> str:
    return (f"    Row(id={id!r}, cls={cls!r}, where={where!r}, holds={holds!r}, cap={cap!r}, lifetime={lifetime!r},"
            f" gap={gap!r}, sites={sites!r}),\n")


def checked(tmp_path: Path, files: dict[str, str], rows: str = "") -> list[str]:
    mod = load()
    mod.ROOT = tmp_path
    gitrepo.init(tmp_path)
    files = {DATA_MAP: (REPO / DATA_MAP).read_text(encoding="utf-8") + f"\nROWS = (\n{rows})\n", **files}
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    gitrepo.stage(tmp_path, *files)
    errors: list[str] = []
    mod.check_data_map(errors)
    return errors


def unlisted(line: int, form: str, qual: str = "f", module: str = MODULE) -> str:
    return f"{module}:{line}: {UNLISTED.format(qual=qual, form=form, module=module)}"


# One case per call form the check must see: the module text and the form it names. Each writes once, at line 3 or 4
# of a function f, with the imports the form needs above it.
FORMS = [
    ("from knight import paths\ndef f(p):\n    paths.write_private(p, b'')\n", "knight.paths.write_private"),
    ("from knight import paths\ndef f(p):\n    paths.replace_private(p, b'')\n", "knight.paths.replace_private"),
    ("from knight import paths\ndef f(p):\n    paths.replace_volatile(p, b'')\n", "knight.paths.replace_volatile"),
    ("from knight import paths\ndef f(p):\n    paths.private_dir(p)\n", "knight.paths.private_dir"),
    ("from knight.paths import write_private as wp\ndef f(p):\n    wp(p, b'')\n", "knight.paths.write_private"),
    ("from . import paths\ndef f(p):\n    paths.private_dir(p)\n", "knight.paths.private_dir"),
    ("import knight.paths as kp\ndef f(p):\n    kp.replace_private(p, b'')\n", "knight.paths.replace_private"),
    ("def f(p):\n    p.write_text('x')\n", ".write_text"),
    ("def f(p):\n    p.write_bytes(b'x')\n", ".write_bytes"),
    ("from pathlib import Path\ndef f(p):\n    Path(p).mkdir(parents=True)\n", ".mkdir"),
    ("def f(self):\n    self.home.touch(mode=0o600)\n", ".touch"),
    ("def f(p):\n    p.symlink_to('t')\n", ".symlink_to"),
    ("def f(p):\n    p.hardlink_to('t')\n", ".hardlink_to"),
    ("def f(p, q):\n    p.rename(q)\n", ".rename"),
    ("def f(p, q):\n    p.replace(q)\n", ".replace"),
    ("def f(p):\n    with p.open('x', encoding='utf-8') as fh:\n        fh.write('x')\n", ".open"),
    ("def f(p):\n    p.open(mode='a')\n", ".open"),
    ("def f(p, how):\n    p.open(how)\n", ".open"),
    ("import os\ndef f(p):\n    os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)\n", "os.open"),
    ("import os as o\ndef f(p):\n    o.open(p, o.O_RDWR)\n", "os.open"),
    ("import os\ndef f(p, flags):\n    os.open(p, flags)\n", "os.open"),
    ("import os\ndef f(p):\n    os.open(p, os.O_RDONLY | getattr(os, 'O_APPEND', 0))\n", "os.open"),
    ("from os import open as op, O_CREAT\ndef f(p):\n    op(p, O_CREAT)\n", "os.open"),
    ("def f(p):\n    open(p, 'w')\n", "builtins.open"),
    ("def f(p):\n    open(p, mode='a')\n", "builtins.open"),
    ("def f(p):\n    open(p, 'rb+')\n", "builtins.open"),
    ("def f(p, mode):\n    open(p, mode)\n", "builtins.open"),
    ("import io\ndef f(p):\n    io.open(p, 'wb')\n", "io.open"),
    ("import os\ndef f(fd):\n    os.fdopen(fd, 'wb')\n", "os.fdopen"),
    ("import os\ndef f(fd):\n    os.fdopen(fd, 'r+', encoding='utf-8')\n", "os.fdopen"),
    ("import os\ndef f(fd):\n    os.write(fd, b'x')\n", "os.write"),
    ("import os\ndef f(a, b):\n    os.replace(a, b)\n", "os.replace"),
    ("import os\ndef f(a, b):\n    os.rename(a, b, src_dir_fd=3, dst_dir_fd=3)\n", "os.rename"),
    ("import os\ndef f(a, b):\n    os.link(a, b, follow_symlinks=False)\n", "os.link"),
    ("import os\ndef f(a, b):\n    os.symlink(a, b)\n", "os.symlink"),
    ("import os\ndef f(a):\n    os.mkdir(a, 0o700, dir_fd=3)\n", "os.mkdir"),
    ("import os\ndef f(a):\n    os.makedirs(a)\n", "os.makedirs"),
    ("import os\ndef f(a):\n    os.truncate(a, 0)\n", "os.truncate"),
    ("import os\ndef f(fd):\n    os.ftruncate(fd, 0)\n", "os.ftruncate"),
    ("import shutil\ndef f(a, b):\n    shutil.copy(a, b)\n", "shutil.copy"),
    ("import shutil\ndef f(a, b):\n    shutil.copytree(a, b)\n", "shutil.copytree"),
    ("from shutil import copyfile\ndef f(a, b):\n    copyfile(a, b)\n", "shutil.copyfile"),
    ("import shutil\ndef f(a, b):\n    shutil.move(a, b)\n", "shutil.move"),
    ("import sqlite3\ndef f(p):\n    sqlite3.connect(p)\n", "sqlite3.connect"),
    ("from sqlite3 import connect as opened\ndef f(p):\n    opened(p)\n", "sqlite3.connect"),
    ("import tempfile\ndef f():\n    tempfile.mkstemp()\n", "tempfile.mkstemp"),
    ("import tempfile\ndef f():\n    tempfile.mkdtemp(prefix='knight-')\n", "tempfile.mkdtemp"),
    ("import tempfile\ndef f():\n    tempfile.NamedTemporaryFile()\n", "tempfile.NamedTemporaryFile"),
    ("from tempfile import TemporaryDirectory\ndef f():\n    with TemporaryDirectory() as tmp:\n        pass\n",
     "tempfile.TemporaryDirectory"),
    ("import tarfile\ndef f(p):\n    tarfile.open(p, 'w:gz')\n", "tarfile.open"),
    ("import tarfile\ndef f(data, how):\n    tarfile.open(fileobj=data, mode=how)\n", "tarfile.open"),
    ("import logging\ndef f(p):\n    logging.FileHandler(p)\n", "logging.FileHandler"),
    ("import logging.handlers\ndef f(p):\n    logging.handlers.RotatingFileHandler(p)\n",
     "logging.handlers.RotatingFileHandler"),
    ("from logging.handlers import RotatingFileHandler\ndef f(p):\n    RotatingFileHandler(p)\n",
     "logging.handlers.RotatingFileHandler"),
    ("import gzip\ndef f(p):\n    gzip.open(p, 'wb')\n", "gzip.open"),
    ("import gzip\ndef f(p):\n    gzip.GzipFile(p, 'wb')\n", "gzip.GzipFile"),
    ("import zipfile\ndef f(p):\n    zipfile.ZipFile(p, 'w')\n", "zipfile.ZipFile"),
    ("import zipfile\ndef f(p):\n    zipfile.ZipFile(p, mode='a')\n", "zipfile.ZipFile"),
    ("import zipfile\ndef f(p):\n    zipfile.ZipFile(p, 'x', zipfile.ZIP_STORED)\n", "zipfile.ZipFile"),
    ("import zipfile\ndef f(p, how):\n    zipfile.ZipFile(p, how)\n", "zipfile.ZipFile"),
    ("import zipfile\ndef f(p, how):\n    zipfile.ZipFile(p, **how)\n", "zipfile.ZipFile"),
    # More forms that write.
    ("import os\ndef f(fd):\n    os.pwrite(fd, b'x', 0)\n", "os.pwrite"),
    ("import os\ndef f(fd):\n    os.pwritev(fd, [b'x'], 0)\n", "os.pwritev"),
    ("import os\ndef f(fd):\n    os.writev(fd, [b'x'])\n", "os.writev"),
    ("import os\ndef f(out, src):\n    os.sendfile(out, src, 0, 1)\n", "os.sendfile"),
    ("import os\ndef f(src, dst):\n    os.copy_file_range(src, dst, 1)\n", "os.copy_file_range"),
    ("import tempfile\ndef f():\n    tempfile.TemporaryFile()\n", "tempfile.TemporaryFile"),
    ("import tempfile\ndef f():\n    tempfile.SpooledTemporaryFile(max_size=10)\n", "tempfile.SpooledTemporaryFile"),
    ("def f(tar, p):\n    tar.extractall(p)\n", ".extractall"),
    ("def f(archive, member, p):\n    archive.extract(member, p)\n", ".extract"),
    ("import lzma\ndef f(p):\n    lzma.open(p, 'wb')\n", "lzma.open"),
    ("import bz2\ndef f(p):\n    bz2.open(p, mode='w')\n", "bz2.open"),
    ("import io\ndef f(p):\n    io.FileIO(p, 'w')\n", "io.FileIO"),
    ("import io\ndef f(p, how):\n    io.FileIO(p, mode=how)\n", "io.FileIO"),
]


@pytest.mark.parametrize(("text", "form"), FORMS, ids=[f"{n}-{form}" for n, (_, form) in enumerate(FORMS)])
def test_each_write_form_is_a_site_no_row_lists(tmp_path, text, form):
    line = next(n for n, t in enumerate(text.splitlines(), 1) if t.startswith("    "))
    assert checked(tmp_path, {MODULE: text}) == [unlisted(line, form)]


# Calls that look like a write and are not one: reads, and the replace of a date or a string.
NOT_WRITES = [
    "def f(p):\n    open(p)\n",
    "def f(p):\n    open(p, 'rb')\n",
    "def f(p):\n    p.open(encoding='utf-8')\n",
    "def f(p):\n    p.open('r')\n",
    "import os\ndef f(p):\n    os.open(p, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, 'O_DIRECTORY', 0))\n",
    "from os import open as op, O_RDONLY\ndef f(p):\n    op(p, O_RDONLY)\n",
    "import os\ndef f(fd):\n    os.fdopen(fd, 'rb', closefd=False)\n",
    "import tarfile, io\ndef f(data):\n    tarfile.open(fileobj=io.BytesIO(data), mode='r:gz')\n",
    "import datetime\ndef f(now):\n    now.replace(tzinfo=datetime.UTC)\n",
    "def f(s):\n    s.replace('a', 'b')\n",
    "import webbrowser\ndef f(url):\n    webbrowser.open(url)\n",
    "import shutil\ndef f(p):\n    shutil.rmtree(p)\n",
    "import lzma\ndef f(p):\n    lzma.open(p)\n",
    "import bz2\ndef f(p):\n    bz2.open(p, 'rb')\n",
    "import io\ndef f(fd):\n    io.FileIO(fd, 'rb', closefd=True)\n",
    "import zipfile\ndef f(p):\n    zipfile.ZipFile(p)\n",
    "import zipfile\ndef f(p):\n    zipfile.ZipFile(p, 'r')\n",
]


@pytest.mark.parametrize("text", NOT_WRITES)
def test_a_read_or_a_replace_of_a_value_is_no_site(tmp_path, text):
    assert checked(tmp_path, {MODULE: text}) == []


def test_a_listed_site_passes_and_sites_are_named_by_qualified_name(tmp_path):
    text = ("from knight import paths\n"
            "paths.private_dir(HOME)\n"
            "class Store:\n"
            "    def save(self, p):\n"
            "        def inner():\n"
            "            p.write_text('x')\n"
            "        inner()\n"
            "def f(p):\n"
            "    paths.write_private(p, b'')\n")
    sites = ((MODULE, "<module>"), (MODULE, "Store.save.inner"), (MODULE, "f"))
    assert checked(tmp_path, {MODULE: text}, row(sites=sites)) == []
    assert checked(tmp_path, {MODULE: text}, row(sites=sites[1:])) == [unlisted(2, "knight.paths.private_dir", "<module>")]


def test_a_row_site_that_no_longer_writes_is_stale(tmp_path):
    text = "def f(p):\n    p.write_text('x')\ndef g(p):\n    return p.read_text()\n"
    errors = checked(tmp_path, {MODULE: text}, row(id="cache", sites=((MODULE, "f"), (MODULE, "g"), ("src/knight/gone.py", "h"))))
    line = errors[0].split(":")[1] if errors else "?"
    assert errors == [
        f"{DATA_MAP}:{line}: {STALE.format(id='cache', module='src/knight/gone.py', qual='h')}",
        f"{DATA_MAP}:{line}: {STALE.format(id='cache', module=MODULE, qual='g')}",
    ]


def test_a_site_in_two_rows_fails(tmp_path):
    text = "def f(p):\n    p.write_text('x')\n"
    errors = checked(tmp_path, {MODULE: text}, row(id="one") + row(id="two"))
    assert len(errors) == 1
    assert errors[0].endswith(TWICE.format(a="one", b="two", module=MODULE, qual="f"))


@pytest.mark.parametrize(("cls", "cap", "lifetime"), [("A", "none", "removed at close"), ("C", "report.MAX", "kept"),
                                                       ("D", "none", "kept after close")])
def test_a_none_cap_or_kept_lifetime_on_class_a_c_or_d_needs_a_gap(tmp_path, cls, cap, lifetime):
    text = "def f(p):\n    p.write_text('x')\n"
    errors = checked(tmp_path, {MODULE: text}, row(id="log", cls=cls, cap=cap, lifetime=lifetime))
    assert len(errors) == 1
    assert errors[0].endswith(NO_GAP.format(id="log", cls=cls, cap=cap, lifetime=lifetime))
    assert checked(tmp_path / "gap", {MODULE: text}, row(id="log", cls=cls, cap=cap, lifetime=lifetime, gap="method 4")) == []


@pytest.mark.parametrize("cls", ["B", "E", "F"])
def test_a_none_cap_on_other_classes_needs_no_gap(tmp_path, cls):
    text = "def f(p):\n    p.write_text('x')\n"
    assert checked(tmp_path, {MODULE: text}, row(cls=cls, cap="none", lifetime="kept")) == []


def test_an_empty_field_or_a_class_outside_a_to_f_fails(tmp_path):
    text = "def f(p):\n    p.write_text('x')\ndef g(p):\n    p.touch()\n"
    errors = checked(tmp_path, {MODULE: text}, row(id="one", holds="") + row(id="two", cls="G", sites=((MODULE, "g"),)))
    assert [e.split(": ", 1)[1] for e in errors] == [EMPTY.format(id="one", field="holds"), CLASS.format(id="two", cls="G")]


def test_the_paths_primitives_are_no_sites_and_their_callers_are(tmp_path):
    files = {
        "src/knight/paths.py": (REPO / "src/knight/paths.py").read_text(encoding="utf-8")
        + "\n\ndef keep(path):\n    write_private(path, b'')\n",
        MODULE: "from knight import paths\ndef f(p):\n    paths.replace_volatile(p, b'')\n",
    }
    keep = next(n for n, t in enumerate(files["src/knight/paths.py"].splitlines(), 1) if t == "    write_private(path, b'')")
    assert checked(tmp_path, files) == [
        unlisted(3, "knight.paths.replace_volatile"),
        unlisted(keep, "knight.paths.write_private", "keep", "src/knight/paths.py"),
    ]


def test_a_module_outside_src_knight_is_not_checked(tmp_path):
    files = {"scripts/tool.py": "def f(p):\n    p.write_text('x')\n", "tests/test_x.py": "def f(p):\n    p.touch()\n"}
    assert checked(tmp_path, files) == []


def test_the_real_tree_is_mapped_and_run_holds_it():
    mod = load()
    errors: list[str] = []
    mod.check_data_map(errors)
    assert errors == []
    assert "check_data_map(errors)" in Path(REPO / "scripts/check_repo.py").read_text(encoding="utf-8").split("def run(")[-1]


PRINTER = "scripts/make_data_map.py"
PAGE = "docs/data-map.md"
DRIFT = "docs/data-map.md: differs from what scripts/make_data_map.py prints; run python scripts/make_data_map.py"
UNTRACKED = "docs/data-map.md: not tracked; run python scripts/make_data_map.py and git add it"


def printed(tmp_path: Path, rows: str) -> str:
    """The page the repository's printer makes from a fixture data map holding `rows`."""
    spec = importlib.util.spec_from_file_location("make_data_map_under_test", REPO / PRINTER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    table = tmp_path.parent / f"{tmp_path.name}-table.py"
    table.write_text((REPO / DATA_MAP).read_text(encoding="utf-8") + f"\nROWS = (\n{rows})\n")
    return mod.render(mod.load(table))


def test_the_page_must_equal_what_the_printer_prints(tmp_path):
    text = "def f(p):\n    p.write_text('x')\n"
    rows = row(id="knightd-log", cap="none", lifetime="kept after close", gap="method 4")
    page = printed(tmp_path, rows)
    assert "## D. Operations and debug" in page and "### knightd-log" in page and "- Gap: method 4" in page
    printer = (REPO / PRINTER).read_text(encoding="utf-8")
    assert checked(tmp_path / "same", {MODULE: text, PRINTER: printer, PAGE: page}, rows) == []
    assert checked(tmp_path / "stale", {MODULE: text, PRINTER: printer, PAGE: page + "edited by hand\n"}, rows) == [DRIFT]
    assert checked(tmp_path / "none", {MODULE: text, PRINTER: printer}, rows) == [UNTRACKED]


def test_the_page_in_the_repository_is_what_the_printer_prints():
    spec = importlib.util.spec_from_file_location("make_data_map_repo", REPO / PRINTER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert (REPO / PAGE).read_text(encoding="utf-8") == mod.render(mod.load())


def _real_row(rid):
    sys.path.insert(0, str(REPO / "src"))
    from knight import datamap

    return next(r for r in datamap.ROWS if r.id == rid)


def test_the_gate_input_row_names_both_places_the_kill_and_its_gaps():
    """Under knightd off macOS the gate's scope.json and input.json land
    in H/tmp, on disk in the Knight home (knightd._tmpdir), and a kill leaves them with nothing to sweep them."""
    gate = _real_row("gate-input")
    assert "system temp folder" in gate.where and "H/tmp" in gate.where and "knightd" in gate.where, gate.where
    assert "kill" in gate.lifetime and "nothing sweeps" in gate.lifetime, gate.lifetime
    assert "method 12" in gate.gap and "known-gaps: " in gate.gap, gate.gap
    title = gate.gap.split("known-gaps: ", 1)[1]
    assert f"| {title} |" in (REPO / "docs/engineering/known-gaps.md").read_text(encoding="utf-8")
    tmp = _real_row("knightd-tmp")
    assert "gate" in tmp.holds, tmp.holds


def test_the_notebook_row_says_what_note_in_names_and_when_the_take_happens():
    """The notebook-slots row and the page say the take happens before Docker has made a container,
    and that note_in_sha256 and note_in_length name the note handed to the tool's command line when it starts, not a
    note a started tool is known to have read. Failed before: the row named the note given to that tool."""
    notebook = _real_row("notebook-slots")
    page = " ".join((REPO / PAGE).read_text(encoding="utf-8").split())
    for phrase in ("before Docker has made a container",
                   "note_in_sha256 and note_in_length name the note handed to the tool's command line when it starts",
                   "not a note a started tool is known to have read"):
        assert phrase in notebook.lifetime, phrase
        assert phrase in page, phrase


def test_the_sealed_evidence_row_names_the_proxys_exchange_log_and_its_bound():
    """run.proxy_facts seals a proxied call's decrypted exchange log in the sealed store, bounded by the
    profile's max_log_bytes and not by container.MAX_OUTPUT, and the egress proxy's image is outside the check."""
    sealed = _real_row("sealed-evidence")
    assert "the egress proxy's decrypted exchange log" in sealed.holds, sealed.holds
    assert "container.MAX_OUTPUT per call for tool output" in sealed.cap, sealed.cap
    assert "max_log_bytes (egress.MAX_LOG_BYTES at most) for a proxied call's exchange log" in sealed.cap, sealed.cap
    assert "the egress proxy in `sandbox/egress/`" in (REPO / PAGE).read_text(encoding="utf-8")
