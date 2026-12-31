"""scripts/check_repo.py checks the trust root table, config/supply/trust.yaml, on every pull request.

`check_trust_roots` reads the table through src/knight/supply.py, the reader Knight runs, so CI and a run refuse the
same table: a key file that no longer matches its pin, a row for OPA, a key file no row names, and a third-party tool
Knight builds from a folder of its own with no row.
"""

import hashlib
import importlib.util
import json
import shutil
from pathlib import Path

import gitrepo
import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
TABLE = "config/supply/trust.yaml"


@pytest.fixture
def check(tmp_path, monkeypatch):
    shutil.copytree(REPO / "config" / "supply", tmp_path / "config" / "supply")
    shutil.copytree(REPO / "catalog", tmp_path / "catalog")
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, ".")
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "ROOT", tmp_path)

    def run() -> list[str]:
        errors: list[str] = []
        mod.check_trust_roots(errors)
        return errors

    run.root, run.mod = tmp_path, mod
    return run


def rows(root: Path, change):
    path = root / TABLE
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    change(doc["rows"])
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")


def test_the_trust_table_passes(check):
    assert check() == []


def test_a_key_file_that_does_not_match_its_pin_fails(check):
    key = check.root / "config" / "supply" / "keys" / "nmap.asc"
    pinned = hashlib.sha256(key.read_bytes()).hexdigest()
    key.write_bytes(key.read_bytes().replace(b"-----END PGP PUBLIC KEY BLOCK-----", b"-----END PGP PUBLIC KEY BLOCK-----\n"))
    got = hashlib.sha256(key.read_bytes()).hexdigest()
    assert check() == [f"{TABLE}: nmap: keys/nmap.asc has SHA-256 {got}, pinned {pinned}; a key changes only with a "
                       "Knight release that moves its pin"]


def test_an_opa_trust_row_fails(check):
    rows(check.root, lambda r: r.append({"tool": "opa", "kind": "none", "identity": "", "key_file": "", "file_sha256": "",
                                         "hosts": ["https://github.com"], "second_source": ["the release checksums"],
                                         "cooldown_days": 7}))
    assert check() == [f"{TABLE}: opa: OPA is Knight's judge, pinned by hash in src/knight/opa.py and the anchor's "
                       "[toolchain]; it moves only with a Knight release and has no trust row"]


def test_a_key_file_no_row_names_fails(check):
    (check.root / "config" / "supply" / "keys" / "extra.asc").write_text("x")
    gitrepo.stage(check.root, "config/supply/keys/extra.asc")
    assert check() == ["config/supply/keys/extra.asc: no row in config/supply/trust.yaml names it"]


# nuclei names its build folder containers/nuclei/, so its gosumdb row is held
# as naabu's is.
@pytest.mark.parametrize("tool", ["naabu", "nuclei"])
def test_a_third_party_tool_with_a_build_folder_and_no_row_fails(check, tool):
    rows(check.root, lambda r: r.remove(next(row for row in r if row["tool"] == tool)))
    assert check() == [f"{TABLE}: {tool} is a third-party tool Knight builds from containers/{tool}/ and has no trust row"]


def test_a_row_for_a_tool_the_catalog_does_not_list_as_third_party_fails(check):
    rows(check.root, lambda r: r.append({**r[-1], "tool": "replay"}))
    assert check() == [f"{TABLE}: replay names no third-party tool in catalog/tools.yaml"]


def test_an_untracked_table_fails(check, monkeypatch):
    (check.root / TABLE).unlink()
    gitrepo.stage(check.root, TABLE)
    assert check() == [f"{TABLE}: missing or not tracked; it names how each third-party tool's upstream signs"]


def test_supply_starts_no_timer_thread_or_sudo():
    # src/knight/supply.py runs only inside a command the operator typed: it imports nothing that starts a thread, a
    # scheduler or a timer, starts no process that could outlive the command, and never names the command that asks
    # for a password to run as root.
    import ast

    source = (REPO / "src" / "knight" / "supply.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {(node.module or "").split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert not imported & {"threading", "sched", "_thread", "asyncio", "multiprocessing", "concurrent"}
    from_signal = {alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module == "signal"
                   for alias in node.names}
    attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not (attributes | names | from_signal) & {"setitimer", "alarm", "Timer", "Thread", "Popen", "fork", "daemon"}
    assert "sudo" not in source.lower()


def test_a_proposed_tools_install_without_a_day_or_the_words_of_its_yes_fails(check, monkeypatch):
    """The checker asks supply.agreed_problems. Failed before: nothing held a yes to its day and its words."""
    def said() -> list[str]:
        errors: list[str] = []
        check.mod.check_tool_locks(errors)
        return [e for e in errors if "PROPOSED_AGREED" in e]

    assert said() == []
    monkeypatch.setattr(check.mod.supply, "PROPOSED_AGREED", {"testssl": ("", "", ""), "nmap": ("2026-12-22", "the owner said yes", "a test")})
    assert len(said()) == 2 and [sum(tool in e for e in said()) for tool in ("nmap", "testssl")] == [1, 1]


def test_a_line_of_the_maintainers_order_that_opens_nothing_or_holds_other_bytes_fails(check, monkeypatch):
    """The checker asks supply.ordered_problems, and supply.lock_problems for the fingerprint. Failed before: there was no such list."""
    def said() -> list[str]:
        errors: list[str] = []
        check.mod.check_tool_locks(errors)
        return [e for e in errors if "supply.ORDERED" in e]

    folder = check.mod.layout.place("smugglex")
    shutil.copytree(REPO / folder, check.root / folder)
    assert said() == []
    monkeypatch.setattr(check.mod.supply, "NO_IDENTITY_EXEMPT", check.mod.supply.NO_IDENTITY_EXEMPT - {"smugglex"})
    monkeypatch.setattr(check.mod.supply, "ORDERED", check.mod.supply.ORDERED | {"smugglex": "0" * 64, "nobody": "0" * 64})
    assert len(said()) == 2 and [sum(tool in e for e in said()) for tool in ("smugglex", "nobody")] == [1, 1]


def test_a_row_for_one_of_knights_own_builds_passes_and_the_catalog_may_not_name_it(check):
    """17B's W1a (D8 A): the recording relay's row, proxy, names no catalog tool and passes, since supply.IN_HOUSE names
    it; a catalog tool of that name is refused by the lock check instead (tests/test_supply_relay.py)."""
    assert "proxy" in {row["tool"] for row in yaml.safe_load((check.root / TABLE).read_text(encoding="utf-8"))["rows"]}
    assert check() == []
    rows(check.root, lambda r: r.append({**next(row for row in r if row["tool"] == "proxy"), "tool": "relay"}))
    assert check() == [f"{TABLE}: relay names no third-party tool in catalog/tools.yaml"]


SECOND = "config/supply/second-images.yaml"


@pytest.fixture
def second(check):
    for name in ("browser", "browser-signin"):
        shutil.copytree(REPO / "containers" / name, check.root / "containers" / name, ignore=shutil.ignore_patterns("__pycache__"))
    gitrepo.stage(check.root, ".")

    def run() -> list[str]:
        errors: list[str] = []
        check.mod.check_second_images(errors)
        return errors

    run.root, run.mod = check.root, check.mod
    return run


@pytest.mark.parametrize("edit", [
    # Four edits that left this checker green, then its other three.
    lambda b: b"# syntax=docker.io/other/reader:1\n" + b, lambda b: b"// syntax=docker.io/other/reader:1\n" + b,
    lambda b: b"#\x0csyntax=docker.io/other/reader:1\n" + b, lambda b: b + b"RUN true \\\\\nFR\\\nOM other\n",
    lambda b: b.replace(b"\nFROM ", b"\nFROM other/"), lambda b: b + b"RUN true \\\\\nFROM other\n",
    lambda b: b + b"RUN <<EOF\\\ntrue\nEOF\\\nFROM other\n"])
def test_any_edit_of_the_second_images_folder_fails_until_a_person_writes_its_hash(second, edit):
    """check_second_images holds containers/browser-signin/ by its hash and reads no Dockerfile."""
    assert second() == []
    path = second.root / "containers/browser-signin" / "Dockerfile"
    before = path.read_bytes()
    path.write_bytes(edit(before))
    assert path.read_bytes() != before
    [error] = second()
    now = second.mod.supply.folder_sha256(second.root / "containers/browser-signin")
    assert error.startswith(f"{SECOND}: containers/browser-signin/ hashes to {now}, and {SECOND} holds ")
    assert error.endswith("a person reads the change beside containers/browser/ and writes the new hash")
    pins = second.root / SECOND
    pins.write_text(pins.read_text().replace(second.mod.supply.second_image_pins(second.root)["browser-signin"]["source_sha256"], now))
    assert second() == []


@pytest.mark.parametrize("file", ["Dockerfile", "requirements.txt", "tool.lock"])
def test_a_moved_pin_of_the_tools_own_folder_fails_the_second_images_row(second, file):
    path = second.root / "containers/browser" / file
    path.write_bytes(path.read_bytes() + b"\n")
    [error] = second()
    assert error.startswith(f"{SECOND}: containers/browser/{file} has SHA-256 {hashlib.sha256(path.read_bytes()).hexdigest()}, and {SECOND} holds ")
    # A file of the tool's folder that pins nothing moves no row.
    path.write_bytes(path.read_bytes()[:-1])
    script = second.root / "containers/browser" / "browse.py"
    script.write_bytes(script.read_bytes() + b"\n")
    assert second() == []
    # A link to the same bytes is refused too: the hash is of a file of the folder.
    path.rename(second.root / "elsewhere")
    path.symlink_to(second.root / "elsewhere")
    [error] = second()
    assert error.startswith(f"{SECOND}: containers/browser/{file} is missing, a link or cannot be read, and {SECOND} holds ")


def test_a_second_images_file_that_is_missing_untracked_or_broken_fails(second):
    path = second.root / SECOND
    held = path.read_bytes()
    path.write_bytes(held + b"more: 1\n")
    [error] = second()
    assert error.startswith(f"{SECOND}: ") and "nothing else" in error
    path.unlink()
    gitrepo.stage(second.root, SECOND)
    assert second() == [f"{SECOND}: missing or not tracked; it holds each second image's folder to the hash a person reviewed"]


def test_the_checker_runs_the_second_images_check():
    source = (REPO / "scripts" / "check_repo.py").read_text(encoding="utf-8")
    assert source.count("    check_second_images(errors)\n") == 1


# A copyleft tool's build folder says its source is upstream's own, and is held to it. Each
# folder here is planted; the shapes are those of the first two the rule meets, jwt_tool, under version 3 of the General
# Public License (GPL), and ghidra, with parts under it.
LINE = "Copyleft source: upstream's own, unmodified."
JWT_SHAPE = """\
FROM python:3.12-slim@sha256:{0}
ADD --checksum=sha256:{0} https://github.com/example/tool/archive/abc.tar.gz /tmp/src/abc.tar.gz
COPY build-requirements.txt requirements.txt /opt/knight/
RUN --network=none mkdir -p /opt/jwt_tool && tar -xzf /tmp/src/abc.tar.gz -C /opt/jwt_tool --strip-components=1 && rm -rf /tmp/src
ENTRYPOINT ["python", "/opt/jwt_tool/jwt_tool.py"]
""".format("a" * 64)
GHIDRA_SHAPE = """\
FROM golang:1@sha256:{0} AS wrapper
WORKDIR /src
COPY wrapper/ ./
RUN --network=none ["go", "build", "-o", "/out/knight-wrapper", "."]
FROM jdk:25@sha256:{0} AS unpack
ADD --checksum=sha256:{0} https://github.com/example/ghidra.zip /tmp/ghidra.zip
COPY gradle-signing-key.asc /opt/knight/gradle-signing-key.asc
RUN --network=none ["/bin/sh", "-c", "set -e; sed -n '/^$/,/^=/p' /opt/knight/gradle-signing-key.asc | base64 -d > /tmp/key.gpg"]
RUN --network=none ["/bin/sh", "-c", "mkdir /tmp/unpacked; cd /tmp/unpacked; jar xf /tmp/ghidra.zip; mv ghidra_12.2_PUBLIC /opt/ghidra"]
FROM jdk:25@sha256:{0}
COPY --from=unpack /opt/ghidra /opt/ghidra
COPY --chmod=0444 check/KnightDecompileOne.java /opt/knight/check/KnightDecompileOne.java
COPY --from=wrapper --chmod=0555 /out/knight-wrapper /usr/local/bin/knight-wrapper
""".format("a" * 64)


NPM_COPY = "COPY package.json package-lock.json ./"
NPM_CI = "RUN npm ci --ignore-scripts --omit=dev --omit=optional --no-audit --no-fund"
NPM_SHAPE = """\
FROM node:24@sha256:{0} AS packages
WORKDIR /opt/rea
{1}
{2}
FROM jdk:25@sha256:{0}
COPY --from=packages /opt/rea /opt/rea
COPY --chmod=0555 driver/driver.mjs /opt/knight/driver/driver.mjs
""".format("a" * 64, NPM_COPY, NPM_CI)


@pytest.fixture
def copyleft(check, monkeypatch):
    """The checker over a checkout whose jwt_tool, a GPL-3.0 row of the catalog, is given a build folder of the test's own."""
    path = check.root / "catalog" / "tools.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert doc["catalog"]["tools"]["jwt_tool"]["license"] == "GPL-3.0"
    doc["catalog"]["tools"]["jwt_tool"]["wrapper"] = "jwt_tool/"
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    spec = importlib.util.spec_from_file_location("check_repo_copyleft", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "ROOT", check.root)

    def run(folder: str = "jwt_tool", dockerfile: str = JWT_SHAPE, readme: str | None = f"# A tool\n\n{LINE}\n") -> list[str]:
        mod.layout.folder(folder, check.root).mkdir(parents=True, exist_ok=True)
        (mod.layout.folder(folder, check.root) / "Dockerfile").write_text(dockerfile, encoding="utf-8")
        if readme is not None:
            (mod.layout.folder(folder, check.root) / "README.md").write_text(readme, encoding="utf-8")
        errors: list[str] = []
        mod.check_copyleft_source(errors)
        return errors

    return run


@pytest.mark.parametrize(("folder", "shape"), [("jwt_tool", JWT_SHAPE), ("ghidra", GHIDRA_SHAPE)])
def test_a_copyleft_folder_that_carries_the_line_and_leaves_upstreams_source_alone_passes(copyleft, folder, shape):
    assert copyleft(folder, shape) == []


def test_the_two_files_an_npm_step_reads_stand_where_it_installs(copyleft):
    """npm reads them in that one folder, and supply forbids it to be /opt/knight, so no npm tool with a part under a GNU license could be built."""
    assert copyleft("rea", NPM_SHAPE) == []
    assert copyleft("rea", NPM_SHAPE.replace(NPM_CI, f"# what the step takes stands in the lock\n\n{NPM_CI}")) == []


@pytest.mark.parametrize(("folder", "old", "new"), [
    ("jwt_tool", "", ""), ("ghidra", "", ""),
    ("rea", NPM_COPY, "COPY package.json package-lock.json fix.js ./"),
    ("rea", NPM_COPY, "COPY fix.js ./"),
    ("rea", NPM_COPY, "COPY package.json package-lock.json /opt/rea/"),
    ("rea", NPM_COPY, "COPY --chmod=0444 package.json package-lock.json ./"),
    ("rea", NPM_COPY, 'COPY ["package.json", "package-lock.json", "./"]'),
    ("rea", NPM_COPY, "COPY  package.json package-lock.json ./"),
    ("rea", NPM_COPY, f"ADD --checksum=sha256:{'a' * 64} https://github.com/example/x.zip /tmp/x.zip\n{NPM_COPY}"),
    ("rea", NPM_COPY, f"COPY --from=docker.io/lab/x@sha256:{'a' * 64} /y /y\n{NPM_COPY}"),
    ("rea", NPM_CI, f"RUN --network=none true\n{NPM_CI}"),
    ("rea", NPM_CI, NPM_CI.replace("npm ci", "npm install")),
    ("rea", NPM_CI, NPM_CI.replace(" --ignore-scripts", "")),
    ("rea", f"{NPM_COPY}\n{NPM_CI}", f"{NPM_CI}\n{NPM_COPY}"),
], ids=["a tool of another kind", "ghidra", "a third file", "another file", "another place", "a flag", "the JSON form", "another spelling", "after a fetch",
        "after another image", "before another step", "before npm install", "before a step with scripts", "after the step"])
def test_no_other_copy_passes_by_the_npm_steps_two_files(copyleft, folder, old, new):
    found = copyleft(folder, NPM_SHAPE.replace(old, new) if old else NPM_SHAPE)
    assert found and all("a copyleft tool's folder puts its own files in /opt/knight alone" in problem for problem in found), found


@pytest.mark.parametrize("sign", ["\f", "\v", "\x85", "\u2028"], ids=["form feed", "vertical tab", "next line", "line separator"])
def test_a_comment_with_a_sign_that_ends_a_line_moves_no_yes_to_another_copy(copyleft, sign):
    """The step's number came from one way to count lines and its text from another, so the COPY above the good one got its yes."""
    found = copyleft("rea", NPM_SHAPE.replace(NPM_COPY, f"# a{sign}# b\nCOPY fix.js ./\n{NPM_COPY}"))
    assert any("COPY puts fix.js of the folder" in problem for problem in found) and not any("package.json" in problem for problem in found), found


def test_the_page_that_gives_the_copyleft_rule_names_its_one_exception_and_why():
    page = (REPO / "docs" / "maintenance.md").read_text(encoding="utf-8")
    [rule] = [line for line in page.splitlines() if "`check_copyleft_source` then holds its `Dockerfile` to it" in line]
    assert f"One line is let past `/opt/knight`: `{NPM_COPY}`, letter for letter" in rule and "of kind `npm_lock`" in rule
    assert "npm reads its two lists only in the folder it installs in" in rule and "hold no source of anybody's" in rule


def test_a_trust_table_that_cannot_be_read_lets_the_npm_steps_files_by_no_more(copyleft, check):
    (check.root / TABLE).write_text("rows: [", encoding="utf-8")
    assert any("COPY puts package.json of the folder" in problem for problem in copyleft("rea", NPM_SHAPE))


@pytest.mark.parametrize(("folder", "shape", "why"), [("jwt_tool", JWT_SHAPE, "jwt_tool's license, GPL-3.0"), ("ghidra", GHIDRA_SHAPE, "the GPL/ folder of Ghidra's release zip")])
@pytest.mark.parametrize(("readme", "times"), [(None, 0), ("# A tool\n", 0), (f"# A tool\n\nWe say: {LINE}\n", 0), (f"{LINE}\n{LINE}\n", 2)],
                         ids=["no readme", "no line", "not a line of its own", "twice"])
def test_a_copyleft_folder_without_the_one_line_is_refused(copyleft, folder, shape, why, readme, times):
    assert copyleft(folder, shape, readme) == [f"containers/{folder}/README.md: holds the line `{LINE}` {times} times and must hold it once, for {why}"]


@pytest.mark.parametrize(("step", "words"), [
    ("COPY fix.py /opt/jwt_tool/jwt_tool.py", "COPY puts fix.py of the folder at /opt/jwt_tool/jwt_tool.py"),
    ("COPY fix.py /opt/jwt_tool/", "COPY puts fix.py of the folder at /opt/jwt_tool/fix.py"),
    ('COPY ["fix.py", "/opt/jwt_tool/"]', "COPY puts fix.py of the folder at /opt/jwt_tool/fix.py"),
    ("ADD fix.py /opt/jwt_tool/", "ADD puts fix.py of the folder at /opt/jwt_tool/fix.py"),
    ("WORKDIR /opt/jwt_tool\nCOPY fix.py .", "COPY puts fix.py of the folder at /opt/jwt_tool/fix.py"),
    ("COPY fix.py /opt/knight/../jwt_tool/", "COPY puts fix.py of the folder at /opt/jwt_tool/fix.py"),
    ("COPY fix.py /tmp/src/", "COPY puts fix.py of the folder at /tmp/src/fix.py"),
    ("ARG PLACE\nCOPY fix.py $PLACE", "COPY fix.py $PLACE holds a variable"),
    ("COPY . /tmp/", "COPY puts . of the folder at /tmp/."),
    ("COPY *.py /tmp/", "COPY puts *.py of the folder at /tmp/*.py"),
    ("COPY <<EOF /opt/jwt_tool/x.py\nprint(1)\nEOF", "COPY puts <<EOF of the folder at /opt/jwt_tool/x.py"),
    ("RUN --network=none cd /opt/jwt_tool && patch -p1 < /opt/knight/a.diff", "RUN edits files with patch"),
    ("RUN --network=none /usr/bin/patch /opt/jwt_tool/x /opt/knight/a.diff", "RUN edits files with patch"),
    ("RUN --network=none git -C /opt/jwt_tool apply /opt/knight/a.diff", "RUN edits files with git apply"),
    ("RUN --network=none sed -i s/a/b/ /opt/jwt_tool/x", "RUN edits files with sed in place"),
    ("RUN --network=none sed -n -Ei.bak s/a/b/p /opt/jwt_tool/x", "RUN edits files with sed in place"),
    ('RUN --network=none ["/bin/sh", "-c", "true; sed --in-place s/a/b/ /opt/jwt_tool/x"]', "RUN edits files with sed in place"),
    ("RUN --network=none perl -pi -e s/a/b/ /opt/jwt_tool/x", "RUN edits files with perl in place"),
])
def test_a_copyleft_folder_whose_build_changes_upstreams_source_is_refused(copyleft, step, words):
    found = copyleft(dockerfile=JWT_SHAPE.replace("ENTRYPOINT", f"{step}\nENTRYPOINT"))
    assert len(found) == 1 and words in found[0] and found[0].startswith("containers/jwt_tool/Dockerfile:"), found


FIRST = "FROM python:3.12-slim@sha256:" + "a" * 64
OWN_STAGE = FIRST + " AS mine\nCOPY fix.py /opt/knight/fix.py\n"


@pytest.mark.parametrize(("folder", "shape", "words"), [
    # A file of the folder reached upstream's source by COPY or ADD in four ways the rule passed.
    ("jwt_tool", OWN_STAGE + JWT_SHAPE.replace("ENTRYPOINT", "COPY --from=mine /opt/knight/fix.py /opt/jwt_tool/jwt_tool.py\nENTRYPOINT"), "COPY takes /opt/knight/fix.py of the stage mine"),
    ("jwt_tool", OWN_STAGE + JWT_SHAPE.replace("ENTRYPOINT", "COPY --from=0 opt/knight /opt/jwt_tool\nENTRYPOINT"), "COPY takes opt/knight of the stage 0"),
    ("jwt_tool", OWN_STAGE + JWT_SHAPE.replace("ENTRYPOINT", "COPY --from=mine /opt /opt\nENTRYPOINT"), "COPY takes /opt of the stage mine"),
    ("jwt_tool", OWN_STAGE + JWT_SHAPE.replace("ENTRYPOINT", "COPY --from=mine /op?/knigh*/ /opt/jwt_tool/\nENTRYPOINT"), "COPY takes /op?/knigh*/ of the stage mine"),
    ("ghidra", GHIDRA_SHAPE.replace("COPY gradle", "COPY mine.zip /tmp/ghidra.zip\nCOPY gradle"), "COPY puts mine.zip of the folder at /tmp/ghidra.zip, where it could change"),
    ("ghidra", GHIDRA_SHAPE.replace("ADD --checksum", "COPY ghidra.zip /tmp/\nADD --checksum"), "COPY puts ghidra.zip of the folder at /tmp/ghidra.zip, where it could change"),
    ("ghidra", GHIDRA_SHAPE.replace("FROM jdk:25@sha256:" + "a" * 64 + "\n", "COPY Decompiler.java /tmp/unpacked\nFROM jdk:25@sha256:" + "a" * 64 + "\n"), "COPY puts Decompiler.java of the folder at /tmp/unpacked, where it could change"),
    ("ghidra", GHIDRA_SHAPE.replace("COPY gradle", "ADD mine.tar /tmp/mine.tar\nCOPY gradle"), "ADD puts mine.tar of the folder at /tmp/mine.tar, and unpacks"),
    # The wrapper's source is let through anywhere, in a stage that holds nothing else, and what is taken from its place is Knight's.
    ("jwt_tool", JWT_SHAPE.replace("ENTRYPOINT", "COPY wrapper/ /opt/jwt_tool/\nENTRYPOINT"), "COPY puts wrapper/ in a stage that holds more than its base"),
    ("ghidra", GHIDRA_SHAPE.replace("/out/knight-wrapper /usr", "/src/main.go /usr"), "COPY takes /src/main.go of the stage wrapper"),
    ("jwt_tool", FIRST + " AS w\nCOPY wrapper/ /src/\n" + JWT_SHAPE.replace(FIRST, "FROM w"), "COPY puts wrapper/ in a stage that holds more than its base"),
], ids=["through a stage", "by its number", "the folder above", "a pattern", "over a checked zip", "over it by its own name", "into a folder under tmp", "a local tar",
        "the wrapper over the tree", "the wrapper's source", "on the wrapper's stage"])
def test_a_file_of_a_copyleft_folder_reaches_upstreams_source_by_no_copy(copyleft, folder, shape, words):
    [found] = copyleft(folder, shape)
    assert words in found


@pytest.mark.parametrize(("step", "tool"), [
    ("cp /opt/knight/fix.py /opt/jwt_tool/jwt_tool.py", "cp"), ("true && /bin/cp -t /opt/jwt_tool /opt/knight/fix.py", "cp"),
    ('["cp", "/opt/knight/fix.py", "/opt/jwt_tool/"]', "cp"), ("cp --target-directory=/opt/jwt_tool /opt/knight/fix.py .", "cp"),
    ("install -m 0755 /opt/knight/fix.py /opt/jwt_tool/jwt_tool.py", "install"), ("mv /opt/knight/fix.py /opt/jwt_tool/", "mv"),
    ("ln -sf /opt/knight/fix.py /opt/jwt_tool/jwt_tool.py", "ln"), ("ed /opt/jwt_tool/x < /opt/knight/a.ed", "ed"),
    ("tee /opt/jwt_tool/x </opt/knight/fix.py", "tee"), ("dd if=/opt/knight/fix.py of=/opt/jwt_tool/x", "dd"),
])
def test_a_step_that_hands_a_file_of_the_folder_to_cp_and_its_like_is_refused(copyleft, step, tool):
    [found] = copyleft(dockerfile=JWT_SHAPE.replace("ENTRYPOINT", f"RUN --network=none {step}\nENTRYPOINT"))
    assert f"RUN hands a file of the folder to {tool} with a place outside /opt/knight" in found


URL = "ADD --checksum=sha256:" + "a" * 64 + " https://github.com/example/tool/archive/abc.tar.gz "


def before_entry(step: str) -> str:
    return JWT_SHAPE.replace("ENTRYPOINT", f"{step}\nENTRYPOINT")


@pytest.mark.parametrize(("folder", "shape", "words"), [
    # A COPY reached the checked archive where the rule could not read what lands where.
    ("ghidra", GHIDRA_SHAPE.replace("COPY gradle", "ARG F=ghidra.zip\nCOPY $F /tmp/\nCOPY gradle", 1), "COPY $F /tmp/ holds a variable"),
    ("ghidra", GHIDRA_SHAPE.replace("/tmp/ghidra.zip\nCOPY gradle", "/tmp/$N\nCOPY ghidra.zip /tmp/\nCOPY gradle", 1), "/tmp/$N holds a variable"),
    ("ghidra", GHIDRA_SHAPE.replace("ADD --checksum", "WORKDIR $N\nADD --checksum", 1).replace(" /tmp/ghidra.zip\nCOPY gradle", " ./\nCOPY ghidra.zip /tmp/\nCOPY gradle", 1), "stands in a folder no WORKDIR of the file names"),
    ("ghidra", GHIDRA_SHAPE.replace(" /tmp/ghidra.zip\nCOPY gradle", " ./\nCOPY ghidra.zip /tmp/\nCOPY gradle", 1), "stands in a folder no WORKDIR of the file names"),
    ("jwt_tool", JWT_SHAPE.replace("RUN --network=none mkdir", "COPY --parents src/abc.tar.gz /tmp/\nRUN --network=none mkdir"), "or --parents"),
    ("ghidra", GHIDRA_SHAPE.replace("ADD --checksum=sha256:" + "a" * 64 + " https://github.com/example/ghidra.zip", "COPY --from=docker.io/lab/zips@sha256:" + "b" * 64 + " /ghidra.zip")
     .replace("COPY gradle", "COPY ghidra.zip /tmp/\nCOPY gradle", 1), "COPY puts ghidra.zip of the folder at /tmp/ghidra.zip"),
    # Upstream's source stood under /opt/knight, where a file of the folder may always land.
    ("jwt_tool", JWT_SHAPE.replace("-C /opt/jwt_tool", "-C /opt/knight/jwt").replace("ENTRYPOINT", "COPY fix.py /opt/knight/jwt/jwt_tool.py\nENTRYPOINT"), "RUN hands a file of the folder to tar"),
    ("jwt_tool", JWT_SHAPE.replace("-C /opt/jwt_tool", "-C/opt/knight/jwt"), "RUN hands a file of the folder to tar"),
    ("jwt_tool", before_entry("RUN --network=none mkdir /opt/knight/jwt && cd /opt/knight/jwt && jar xf /tmp/abc.zip"), "RUN hands a file of the folder to jar"),
    ("jwt_tool", before_entry("WORKDIR /opt/knight/jwt\nRUN --network=none unzip /tmp/abc.zip"), "RUN hands a file of the folder to unzip"),
    ("jwt_tool", before_entry(URL + "/opt/knight/abc.tar.gz"), "ADD puts https://github.com/example/tool/archive/abc.tar.gz, which is upstream's, at /opt/knight/abc.tar.gz"),
    ("ghidra", GHIDRA_SHAPE.replace("COPY --chmod", "COPY --from=unpack /opt/ghidra /opt/knight/ghidra\nCOPY --chmod"), "COPY takes /opt/ghidra of the stage unpack to /opt/knight/ghidra"),
    ("ghidra", GHIDRA_SHAPE.replace("COPY --chmod", "COPY --from=unpack /tmp/unpacked /opt/knight/ghidra\nCOPY --chmod"), "COPY takes /tmp/unpacked of the stage unpack to /opt/knight/ghidra"),
    ("jwt_tool", before_entry("COPY --from=docker.io/lab/tool@sha256:" + "b" * 64 + " /opt/tool /opt/knight/tool"), "to /opt/knight/tool; nothing but the folder's own files"),
    # A file of the folder unpacked over the tree, or read through a mount with no COPY at all.
    ("jwt_tool", before_entry("RUN --network=none tar -xf /opt/knight/fix.tar -C /opt/jwt_tool"), "RUN hands a file of the folder to tar"),
    ("jwt_tool", before_entry("RUN --network=none unzip -o /opt/knight/fix.zip -d /opt/jwt_tool"), "RUN hands a file of the folder to unzip"),
    ("jwt_tool", before_entry("RUN --network=none cd /opt/knight; cp fix.py /opt/jwt_tool/jwt_tool.py"), "RUN hands a file of the folder to cp"),
    ("jwt_tool", before_entry("RUN --network=none --mount=type=bind,source=.,target=/ctx cp /ctx/fix.py /opt/jwt_tool/jwt_tool.py"), "RUN mounts the build folder"),
    ("jwt_tool", before_entry("RUN --network=none --mount=target=/ctx cp /ctx/fix.py /opt/jwt_tool/jwt_tool.py"), "RUN mounts the build folder"),
    ("jwt_tool", OWN_STAGE + before_entry("RUN --network=none --mount=type=bind,from=mine,source=/opt/knight,target=/ctx cp /ctx/fix.py /opt/jwt_tool/x"), "RUN mounts the build folder"),
], ids=["a file a variable names", "a place a variable names", "a folder a variable names", "a folder the image names", "with its parents", "over an image's archive", "unpacked in Knight's folder", "the same, stuck to its flag",
        "the same, by cd", "the same, by WORKDIR", "fetched to Knight's folder", "a stage's tree in Knight's folder", "a tree under tmp in Knight's folder", "an image's tree in Knight's folder",
        "a tar over the tree", "a zip over the tree", "a cp by cd", "a mount", "a mount with no type", "a mount of a stage"])
def test_nothing_stands_where_the_rule_cannot_tell_knights_file_from_upstreams(copyleft, folder, shape, words):
    found = copyleft(folder, shape)
    # A file of the folder that lands on the archive in /tmp is refused for its own place too.
    assert len([one for one in found if words in one]) == 1 and all("COPY puts ghidra.zip of the folder at /tmp/ghidra.zip" in one for one in found if words not in one), found


IN_TMP = FIRST + " AS up\n" + URL + "/src/abc.tar.gz\nRUN --network=none mkdir /opt/jwt_tool && tar -xzf /src/abc.tar.gz -C /opt/jwt_tool --strip-components=1\n" + FIRST + "\n"


@pytest.mark.parametrize(("folder", "shape", "words"), [
    # Upstream's tree, or its archive, stood in /tmp itself, and a file of the folder landed on it by its own name.
    ("jwt_tool", IN_TMP + "COPY --from=up /opt/jwt_tool /tmp/\nCOPY jwt_tool.py /tmp/\n", "COPY puts jwt_tool.py of the folder at /tmp/jwt_tool.py"),
    ("jwt_tool", JWT_SHAPE.replace("-C /opt/jwt_tool", "-C /tmp").replace("ENTRYPOINT", "COPY jwt_tool.py /tmp/\nENTRYPOINT"), "COPY puts jwt_tool.py of the folder at /tmp/jwt_tool.py"),
    ("jwt_tool", before_entry("COPY artifacts /tmp/"), "COPY puts artifacts of the folder at /tmp/artifacts"),
    ("jwt_tool", before_entry("COPY ./artifacts/x.tar.xz /tmp/"), "COPY puts ./artifacts/x.tar.xz of the folder at /tmp/x.tar.xz"),
    # Docker lowers a mount's words, and a cache may start from a stage.
    ("jwt_tool", before_entry("RUN --mount=type=BIND,source=.,target=/ctx cp /ctx/fix.py /opt/jwt_tool/jwt_tool.py"), "RUN mounts the build folder"),
    ("jwt_tool", OWN_STAGE + before_entry("RUN --mount=type=cache,FROM=mine,source=/opt/knight,target=/ctx cp /ctx/fix.py /opt/jwt_tool/x"), "RUN mounts the build folder"),
    # A path with two slashes, one with a step to itself, and two read from / since no line names a folder.
    ("jwt_tool", before_entry("RUN --network=none cp //opt/knight/fix.py /opt/jwt_tool/jwt_tool.py"), "RUN hands a file of the folder to cp"),
    ("jwt_tool", before_entry("RUN --network=none cp /opt/./knight/fix.py /opt/jwt_tool/jwt_tool.py"), "RUN hands a file of the folder to cp"),
    ("jwt_tool", before_entry("RUN --network=none mv opt/jwt_tool opt/knight/jwt"), "RUN hands a file of the folder to mv"),
    # The wrapper's source handed on by a step, from where a later stage would take it as built.
    ("ghidra", GHIDRA_SHAPE.replace('RUN --network=none ["go", "build", "-o", "/out/knight-wrapper", "."]', "RUN --network=none cp /src/main.go /out/x"), "RUN hands a file of the folder to cp"),
    ("ghidra", GHIDRA_SHAPE.replace('RUN --network=none ["go", "build", "-o", "/out/knight-wrapper", "."]', "RUN --network=none cp main.go /out/x"), "RUN hands a file of the folder to cp"),
], ids=["a stage's tree in tmp", "a tar in tmp", "the artifacts' folder", "one of them by another spelling", "a mount in capitals", "a cache from a stage", "two slashes", "a step to itself",
        "no folder named", "the wrapper's source", "the same from where it stands"])
def test_a_file_of_the_folder_lands_in_knights_folder_alone_and_no_step_hands_it_on(copyleft, folder, shape, words):
    [found] = copyleft(folder, shape)
    assert words in found


TAR = "COPY fix.tar /opt/knight/fix.tar\n"


@pytest.mark.parametrize(("steps", "tool"), [
    ("WORKDIR /opt/jwt_tool\nRUN --network=none tar -xf /opt/knight/fix.tar", "tar"), ("RUN --network=none cd /opt/jwt_tool && tar -xf /opt/knight/fix.tar", "tar"),
    ("RUN --network=none tar -xf /opt/knight/fix.tar", "tar"), ("WORKDIR /opt/jwt_tool\nRUN --network=none unzip -o /opt/knight/fix.tar", "unzip"),
    ("WORKDIR /opt/jwt_tool\nRUN --network=none jar xf /opt/knight/fix.tar", "jar"), ("RUN --network=none cd $X && bsdtar -xf /opt/knight/fix.tar", "bsdtar"),
    ("WORKDIR /opt/jwt_tool\nRUN --network=none cpio -id < /opt/knight/fix.tar", "cpio"),
], ids=["by WORKDIR", "by cd", "at the root", "a zip", "by jar", "a folder a variable names", "by cpio"])
def test_an_archive_of_the_folder_is_not_unpacked_where_a_step_stands(copyleft, steps, tool):
    # An unpacker that named no place was asked about its place only when it stood in /opt/knight.
    [found] = copyleft(dockerfile=before_entry(TAR + steps))
    assert f"RUN hands a file of the folder to {tool} with a place outside /opt/knight" in found


@pytest.mark.parametrize("steps", ["RUN --network=none tar -xf /opt/knight/fix.tar -C /opt/knight/y", "WORKDIR /opt/knight/y\nRUN --network=none tar -xf ../fix.tar",
                                   "RUN --network=none unzip /opt/knight/fix.tar -d /opt/knight/y", "WORKDIR /opt/jwt_tool\nRUN --network=none tar -xf /tmp/abc.tar"])
def test_an_archive_of_the_folder_is_unpacked_in_knights_folder_and_upstreams_beside_it(copyleft, steps):
    assert copyleft(dockerfile=before_entry(TAR + steps)) == []


def test_a_file_of_the_folder_under_tmp_is_refused_and_the_steps_the_real_folders_hold_pass(copyleft):
    [found] = copyleft(dockerfile=JWT_SHAPE.replace("ENTRYPOINT", "COPY fix.py /tmp/\nENTRYPOINT"))
    assert "COPY puts fix.py of the folder at /tmp/fix.py" in found and "in /opt/knight alone" in found
    for step in ("RUN --network=none pip install --no-index --find-links=/tmp/wheels --require-hashes -r /opt/knight/requirements.txt",
                 "RUN --network=none cp /opt/knight/a.py /opt/knight/b.py", "RUN --network=none mv /opt/jwt_tool/a /opt/jwt_tool/b",
                 "RUN --network=none cd /opt/jwt_tool && cp a b && tar -xf /tmp/abc.tar", "RUN --network=none --mount=type=cache,target=/root/.cache true",
                 "RUN --network=none --mount=type=bind,from=docker.io/lab/x@sha256:" + "b" * 64 + ",target=/x cp /x/a /opt/a",
                 "COPY --from=docker.io/library/busybox@sha256:" + "b" * 64 + " /tmp/x /opt/x"):
        assert copyleft(dockerfile=JWT_SHAPE.replace("ENTRYPOINT", f"{step}\nENTRYPOINT")) == [], step


TSHARK_SHAPE = """\
FROM debian:13-slim@sha256:{0} AS build
COPY artifacts/wireshark-5.0.1.tar.xz /src/wireshark.tar.xz
RUN --network=none tar -xJf /src/wireshark.tar.xz -C /src --strip-components=1
FROM debian:13-slim@sha256:{0}
COPY --from=build /out/ /usr/local/
""".format("a" * 64)
TSHARK_LOCK = {"artifacts": [{"name": "wireshark-5.0.1.tar.xz", "sha256": "c" * 64, "size": None, "url": "https://example.com/wireshark-5.0.1.tar.xz"}]}


def test_an_archive_the_tool_lock_names_is_upstreams_own_and_any_other_file_under_artifacts_is_the_folders(copyleft, check):
    # Knight checks the archive's signature and hash on the host and places it there, as nmap's build takes its own.
    (check.root / "containers/tshark").mkdir(parents=True)
    lock = check.root / "containers/tshark" / "tool.lock"
    refused = "containers/tshark/Dockerfile:2: COPY puts artifacts/wireshark-5.0.1.tar.xz of the folder at /src/wireshark.tar.xz"
    for text in (None, "no lock", json.dumps({"artifacts": [dict(TSHARK_LOCK["artifacts"][0], name="other.tar.xz")]}), json.dumps({"artifacts": [{"name": "wireshark-5.0.1.tar.xz"}]})):
        if text is not None:
            lock.write_text(text, encoding="utf-8")
        [found] = copyleft("tshark", TSHARK_SHAPE)
        assert found.startswith(refused), text
    lock.write_text(json.dumps(TSHARK_LOCK), encoding="utf-8")
    assert copyleft("tshark", TSHARK_SHAPE) == []
    assert copyleft("tshark", TSHARK_SHAPE.replace("/src/wireshark.tar.xz\n", "/tmp/wireshark.tar.xz\n", 1)) == []
    # By any spelling of its name it is upstream's, so it never stands in /opt/knight, alone or with the whole folder.
    assert copyleft("tshark", TSHARK_SHAPE.replace("COPY artifacts/", "COPY ./artifacts/")) == []
    for source in ("artifacts/wireshark-5.0.1.tar.xz", "./artifacts/wireshark-5.0.1.tar.xz", "artifacts", "artifacts/", "art*", "artifacts/*.xz", ".", "./"):
        [found] = copyleft("tshark", TSHARK_SHAPE.replace("RUN ", f"COPY {source} /opt/knight/\nRUN ", 1))
        assert f"COPY puts {source}, which is upstream's, at /opt/knight" in found, source
    # The folder's own file does not land on it, nor does the whole folder of archives, and the wrapper's source does not
    # stand beside it.
    for step in ("/tmp/w.xz\nCOPY w.xz /tmp/\n", "/src/w.xz\nCOPY artifacts /tmp/\n"):
        [found] = copyleft("tshark", TSHARK_SHAPE.replace("/src/wireshark.tar.xz\n", step, 1))
        assert "of the folder at /tmp/" in found and "in /opt/knight alone" in found
    handed, beside = copyleft("tshark", TSHARK_SHAPE.replace("RUN ", "COPY wrapper/ /src/\nRUN ", 1))
    assert "RUN hands a file of the folder to tar" in handed and "COPY puts wrapper/ in a stage that holds more than its base" in beside


@pytest.mark.parametrize(("spelling", "held"), [
    ("GPL-3.0", True), ("GPL-2.0-or-later", True), ("GPL-3.0-only", True), ("AGPL-3.0", True), ("LGPL-2.1", True), ("GPL-2.0+", True), ("MIT OR GPL-2.0", True),
    ("GPLv3", None), ("GPL", None), ("LGPL-2.1-orlater", None), ("GNU General Public License v3", None), ("gpl-3.0", None), ("MIT AND GPL", None), ("MIT", False),
])
def test_a_license_that_names_a_gnu_license_is_held_or_is_an_error_and_never_left_alone(check, monkeypatch, spelling, held):
    path = check.root / "catalog" / "tools.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    doc["catalog"]["tools"]["jwt_tool"].update(wrapper="jwt_tool/", license=spelling)
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    (check.root / "containers/jwt_tool").mkdir(parents=True, exist_ok=True)
    (check.root / "containers/jwt_tool" / "Dockerfile").write_text(JWT_SHAPE, encoding="utf-8")
    spec = importlib.util.spec_from_file_location("check_repo_license", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "ROOT", check.root)
    errors: list[str] = []
    mod.check_copyleft_source(errors)
    odd = f"catalog/tools.yaml: jwt_tool's license, {spelling}, names a GNU license in a spelling the copyleft rule does not read"
    assert [e.startswith(odd) for e in errors] == ([True] if held is None else [False] if held else [])
    assert not held or errors[0].startswith("containers/jwt_tool/README.md: holds the line")


def test_a_folder_that_says_the_line_is_held_to_it_whatever_its_license_and_one_that_does_not_is_left_alone(copyleft):
    changed = JWT_SHAPE.replace("ENTRYPOINT", "RUN --network=none sed -i s/a/b/ /opt/x\nENTRYPOINT")
    [found] = copyleft("smugglex", changed)
    assert "containers/smugglex/Dockerfile:5: RUN edits files with sed in place" in found
    assert copyleft("smugglex", changed, "# A tool under another license\n") == []


def test_the_checkouts_own_copyleft_folders_pass_and_the_checker_runs_the_rule():
    source = (REPO / "scripts" / "check_repo.py").read_text(encoding="utf-8")
    assert source.count("\n    check_copyleft_source(errors)\n") == 1
    page = (REPO / "docs" / "maintenance.md").read_text(encoding="utf-8")
    assert f"`{LINE}`" in page and "`check_copyleft_source`" in page
