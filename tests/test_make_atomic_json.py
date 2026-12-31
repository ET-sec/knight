"""Knight's own reader of the invoke-atomic image's YAML files, and the trees it stores.

The image once read each Atomic file through powershell-yaml 0.4.12, whose bundled YamlDotNet has a known flaw. Now
scripts/make_atomic_json.py reads the pinned files at review time and the image answers from the stored trees. These
tests hold the reader to what powershell-yaml gave, value by value, over every file of the set: `theirs` below is that
module's own conversion (powershell-yaml.psm1, Convert-ValueToProperType and the two converters beside it, sha256
d4602bc7... of the package), written again from its source and from .NET's parsing rules, and it shares no line with the
reader. They hold the reader to refuse every form the files do not use, the folder to the script's output, and the image
to hold no parser. All failed before: there was no reader, no trees folder and no module.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import shutil
from decimal import Decimal, InvalidOperation
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
FOLDER = REPO / "containers/invoke-atomic"


def load():
    spec = importlib.util.spec_from_file_location("make_atomic_json_under_test", REPO / "scripts" / "make_atomic_json.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mod = load()
FILES = mod.sources(REPO)


# --- the proof: every reviewed file reads as powershell-yaml read it -----------------------------------------------------

def theirs(node):
    """powershell-yaml 0.4.12's Convert-YamlDocumentToPSObject over a composed node, as (type, value) pairs."""
    if isinstance(node, yaml.MappingNode):
        # A PowerShell @{} takes the last of two keys that differ in case alone; the test below shows no file has two.
        return ("hashtable", {key.value: theirs(value) for key, value in node.value})
    if isinstance(node, yaml.SequenceNode):
        return ("list", [theirs(item) for item in node.value])
    text = node.value
    if node.style is not None:
        return ("string", text)
    # [boolean]::TryParse: true or false in any case, white space around it allowed.
    if text.strip().lower() in ("true", "false"):
        return ("bool", text.strip().lower() == "true")
    # [BigInteger]::TryParse and then [decimal] and [double], all under NumberStyles.Float and the invariant culture.
    number = re.fullmatch(r"\s*[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?\s*", text, re.ASCII)
    if number:
        try:
            value = Decimal(text.strip())
        except InvalidOperation:
            return ("string", text)
        return ("int", int(value)) if value == value.to_integral_value() else ("float", float(value))
    if text.strip().lower().lstrip("+-") in ("nan", "infinity", "\u221e"):
        return ("float", text)
    return ("null", None) if text in ("", "~", "null", "Null", "NULL") else ("string", text)


def ours(value):
    if isinstance(value, dict):
        return ("hashtable", {key: ours(item) for key, item in value.items()})
    if isinstance(value, list):
        return ("list", [ours(item) for item in value])
    return ({bool: "bool", int: "int", str: "string", type(None): "null"}[type(value)], value)


def flat(typed, path=""):
    kind, value = typed
    if kind == "hashtable":
        return [row for key, item in value.items() for row in flat(item, f"{path}/{key}")]
    if kind == "list":
        return [row for n, item in enumerate(value) for row in flat(item, f"{path}/{n}")]
    return [(path, kind, value)]


@pytest.mark.parametrize("place", sorted(FILES))
def test_every_reviewed_file_reads_value_for_value_as_powershell_yaml_read_it(place):
    text = FILES[place].decode("utf-8") + "\n"
    want = theirs(yaml.compose(text, Loader=yaml.SafeLoader))
    got = ours(mod.read(FILES[place]))
    assert flat(got) == flat(want) and got == want
    assert len(flat(got)) >= 4


# powershell-yaml 0.4.12's own output for the same files, written by record-powershell-yaml.ps1 beside it in the last image
# that held the module. `theirs` above is a second reading of the module's source; this is the
# module. It cannot be made again once no image holds the parser, so a missing record fails here and is never skipped.
RECORD = REPO / "tests" / "fixtures" / "invoke-atomic" / "powershell-yaml-0.4.12.jsonl"
# The allowlist was recorded before its comment lines were worded anew. A comment gives no value, so the record of the file as it
# was still holds each value of the file as it is, and the comparison below shows it.
RECORDED_AS = {"allowlist.yaml": "e0ca53146f3446fb1ea030dc9c9919508407b866fe8d22bb9db85527aee4d19d"}
DOTNET = {dict: "Hashtable", list: "List`1", bool: "Boolean", int: "Int32", str: "String", type(None): "null"}


def nodes(value, at=()):
    whole = isinstance(value, (dict, list))
    yield (json.dumps(at), DOTNET[type(value)], len(value) if whole else value)
    for key, item in (value.items() if isinstance(value, dict) else enumerate(value) if whole else ()):
        yield from nodes(item, (*at, key))


@pytest.mark.parametrize("place", sorted(FILES))
def test_every_reviewed_file_reads_as_powershell_yamls_recorded_output(place):
    head, *rows = [json.loads(line) for line in RECORD.read_text(encoding="utf-8").splitlines()]
    assert head == {"format": "knight-powershell-yaml-record/1", "module": "0.4.12"}
    sha = RECORDED_AS.get(place) or hashlib.sha256(FILES[place]).hexdigest()
    recorded = [(json.dumps(row["at"]), row["type"], row["value"]) for row in rows if row["sha256"] == sha]
    got = list(nodes(mod.read(FILES[place])))
    assert len(recorded) >= 4 and sorted(recorded, key=lambda row: row[0]) == sorted(got, key=lambda row: row[0])


def test_every_allowlisted_test_is_in_its_stored_tree_whole():
    """What the build stops on: a test the reader could not give whole would stop working in the image."""
    listed = mod.read(FILES["allowlist.yaml"])["tests"]
    assert listed
    for row in listed:
        place = f"{row['technique']}/{row['technique']}.yaml"
        raw = FILES[place]
        stored = json.loads((FOLDER / "yaml" / f"{hashlib.sha256(raw).hexdigest()}.json").read_text(encoding="ascii"))
        [test] = [t for t in stored["tree"]["atomic_tests"] if t["auto_generated_guid"] == f"s:{row['guid']}"]
        [upstream] = [t for t in yaml.safe_load(raw)["atomic_tests"] if t["auto_generated_guid"] == row["guid"]]
        for key in ("command", "cleanup_command", "name"):
            assert test["executor"][key] == f"s:{upstream['executor'][key]}" and upstream["executor"][key], (row["guid"], key)
        assert test["name"] == f"s:{row['name']}" and set(test) == set(upstream) and set(test["executor"]) == set(upstream["executor"])


def test_an_empty_plain_value_is_null_as_powershell_yaml_gives_it():
    # T1082.yaml holds one, the Azure test's username default. A reader that refused it would refuse the one
    # allowlisted test's file whole.
    tree = mod.read(FILES["T1082/T1082.yaml"])
    [path] = [path for path, kind, _ in flat(ours(tree)) if kind == "null"]
    assert path.endswith("/input_arguments/username/default")
    assert mod.read(b"a:\nb: ''\n") == {"a": None, "b": ""}


# --- what the reader takes and what it refuses -----------------------------------------------------------------------------

def test_the_reader_gives_each_type():
    raw = b"s: some text\nq: \"yes\"\nz: '1.5'\nt: true\nf: false\nn: 12\nm: -3\no: 0\nl:\n- a\n- 2\nb: |\n  one\n  two\nc: |-\n  x\n"
    assert mod.read(raw) == {"s": "some text", "q": "yes", "z": "1.5", "t": True, "f": False, "n": 12, "m": -3, "o": 0,
                             "l": ["a", 2], "b": "one\ntwo\n", "c": "x"}


@pytest.mark.parametrize("value", ["yes", "No", "on", "OFF", "y", "N", "~", "null", "NULL", "True", "FALSE", "1.5", ".5", "5.", "1e3",
                                   "+5", "007", "0x1f", "0o17", "1_000", "12:30:45", "2026-12-22", "2026-12-22T10:00:00Z", ".inf",
                                   "-.INF", ".nan", "Infinity", "-infinity", "NaN", "12345678901", "-0", "="])
def test_a_plain_value_two_readers_could_type_two_ways_is_refused(value):
    with pytest.raises(mod.AtomicYamlError) as refused:
        mod.read(f"a: b\nk: {value}\n".encode())
    assert str(refused.value) == "line 2 writes a plain value another YAML reader could take for another type; quote it"
    assert mod.read(f"k: '{value}'\n".encode()) == {"k": value}


@pytest.mark.parametrize("raw, words", [
    (b"a: &x 1\n", "line 1 writes a YAML anchor or alias"),
    (b"a: b\nc: *a\n", "line 2 writes a YAML anchor or alias"),
    (b"a: !!str 1\n", "line 1 writes a YAML tag"),
    (b"a: !x b\n", "line 1 writes a YAML tag"),
    (b"a: [b, c]\n", "line 1 writes a list or mapping in brackets"),
    (b"a: {b: c}\n", "line 1 writes a list or mapping in brackets"),
    (b"a: >\n  b\n  c\n", "line 1 writes a folded block; write it as a literal block, |"),
    (b"a: b\n  c\n", "line 1 writes a plain or quoted value over more than one line"),
    (b"a: \"b\n  c\"\n", "line 1 writes a plain or quoted value over more than one line"),
    (b"a: b\nA: c\n", "line 2 repeats a key its mapping already holds, in the same case or another"),
    (b"a: b\na: c\n", "line 2 repeats a key its mapping already holds, in the same case or another"),
    (b"<<: b\n", "line 1 writes a mapping key that is not one line of text, or a merge key"),
    (b"? - a\n: b\n", "line 1 writes a mapping key that is not one line of text, or a merge key"),
    (b"'': b\n", "line 1 writes a mapping key that is not one line of text, or a merge key"),
    (b"---\na: b\n", "the file writes a YAML document marker or directive"),
    (b"%YAML 1.1\n---\na: b\n", "the file writes a YAML document marker or directive"),
    (b"a: b\n...\n", "the file holds a second document or a document end marker"),
    (b"a: b\n---\nc: d\n", "the file holds a second document or a document end marker"),
    (b"- a\n", "the file's top level is not a mapping"),
    (b"", "the file holds no document"),
    (b"# a comment alone\n", "the file holds no document"),
    (b"a: b: c\n", "line 1 is not YAML this reader can follow"),
    (b'a: "b\\n"\n', "line 1 writes an escape in a double-quoted value"),
    (b'a: b\nc: "\\uD800"\n', "line 2 writes an escape in a double-quoted value"),
    (b'"a\\t": b\n', "line 1 writes an escape in a double-quoted value"),
    # PyYAML gives no line for these two, so none is named.
    (b'a: b\nc: "\\U00110000"\n', "the file is not YAML this reader can follow"),
    (b'a: b\nc: "\\UFFFFFFFF"\n', "the file is not YAML this reader can follow"),
    (b"\xef\xbb\xbfa: b\n", "line 1 holds a byte that is not printable ASCII"),
    (b"a: b\nc: \xc3\xa9\n", "line 2 holds a byte that is not printable ASCII"),
    (b"a: b\r\n", "line 1 holds a byte that is not printable ASCII"),
    (b"a: b\tc\n", "line 1 holds a byte that is not printable ASCII"),
])
def test_a_form_the_files_do_not_use_is_refused_in_words_that_quote_nothing(raw, words):
    with pytest.raises(mod.AtomicYamlError) as refused:
        mod.read(raw)
    assert str(refused.value) == words


def nested(levels: int) -> bytes:
    return b"".join(b"  " * n + b"k:\n" for n in range(levels - 1)) + b"  " * (levels - 1) + b"k: v\n"


def test_each_cap_takes_its_own_size_and_refuses_one_more():
    pad = mod.MAX_BYTES - len(b"a: b\n#\n")
    assert mod.read(b"a: b\n#" + b"x" * pad + b"\n") == {"a": "b"}
    with pytest.raises(mod.AtomicYamlError, match=f"^the file is over {mod.MAX_BYTES} bytes$"):
        mod.read(b"a: b\n#" + b"x" * (pad + 1) + b"\n")
    assert mod.read(b"a: " + b"x" * mod.MAX_SCALAR + b"\n") == {"a": "x" * mod.MAX_SCALAR}
    with pytest.raises(mod.AtomicYamlError, match=f"^line 1 holds a value over {mod.MAX_SCALAR} bytes$"):
        mod.read(b"a: " + b"x" * (mod.MAX_SCALAR + 1) + b"\n")
    mod.read(nested(mod.MAX_DEPTH))
    with pytest.raises(mod.AtomicYamlError, match=f"nests deeper than {mod.MAX_DEPTH} levels$"):
        mod.read(nested(mod.MAX_DEPTH + 1))
    # One mapping, one key and its list, then the items.
    items = mod.MAX_NODES - 3
    assert len(mod.read(b"a:\n" + b"- b\n" * items)["a"]) == items
    with pytest.raises(mod.AtomicYamlError, match=f"^the file holds over {mod.MAX_NODES} values$"):
        mod.read(b"a:\n" + b"- b\n" * (items + 1))


def test_the_caps_leave_the_reviewed_files_room():
    assert max(len(raw) for raw in FILES.values()) * 2 < mod.MAX_BYTES


# --- the stored trees --------------------------------------------------------------------------------------------------------

def test_the_trees_folder_is_what_the_script_writes():
    assert mod.problems(REPO) == []
    assert {p.name for p in (FOLDER / "yaml").iterdir()} == {f"{hashlib.sha256(raw).hexdigest()}.json" for raw in FILES.values()}


def copied(tmp_path: Path) -> Path:
    shutil.copytree(FOLDER, tmp_path / mod.FOLDER)
    shutil.copytree(REPO / mod.COPIES, tmp_path / mod.COPIES)
    return tmp_path


def test_a_missing_an_extra_and_a_changed_tree_are_each_named(tmp_path):
    root = copied(tmp_path)
    assert mod.problems(root) == []
    first, second, *_ = sorted((root / "containers/invoke-atomic" / "yaml").iterdir())
    first.write_bytes(first.read_bytes().replace(b'"s:', b'"s: ', 1))
    second.rename(second.with_name("0" * 64 + ".json"))
    said = mod.problems(root)
    assert said == [f"containers/invoke-atomic/yaml/{'0' * 64}.json: no file of the set has this hash; delete it",
                    f"containers/invoke-atomic/yaml/{first.name}: differs from what scripts/make_atomic_json.py writes; run it",
                    f"containers/invoke-atomic/yaml/{second.name}: missing; run scripts/make_atomic_json.py"]


def test_a_copy_that_is_not_the_pinned_file_gives_no_tree(tmp_path):
    root = copied(tmp_path)
    copy = root / mod.COPIES / "T1082.yaml"
    copy.write_bytes(copy.read_bytes() + b"\n")
    assert mod.problems(root) == ["containers/invoke-atomic/yaml: tests/fixtures/invoke-atomic/T1082.yaml is not the file the Dockerfile pins for T1082/T1082.yaml"]


def test_an_atomic_file_added_in_another_form_is_refused(tmp_path):
    root = copied(tmp_path)
    dockerfile = root / "containers/invoke-atomic" / "Dockerfile"
    text = dockerfile.read_text(encoding="utf-8")
    assert text.count("/opt/atomics/T1082/T1082.yaml\n") == 1
    dockerfile.write_text(text.replace("/opt/atomics/T1082/T1082.yaml\n", "/opt/atomics/T1082/T1083.yaml\n"), encoding="utf-8")
    assert mod.problems(root) == ["containers/invoke-atomic/yaml: the Dockerfile adds a file under /opt/atomics that is no <technique>/<technique>.yaml with its SHA-256"]


def test_every_stored_string_carries_its_mark_so_none_is_read_as_a_date():
    def strings(value):
        if isinstance(value, dict):
            return [s for item in value.values() for s in strings(item)]
        if isinstance(value, list):
            return [s for item in value for s in strings(item)]
        return [value] if isinstance(value, str) else []

    for path in (FOLDER / "yaml").iterdir():
        doc = json.loads(path.read_text(encoding="ascii"))
        assert set(doc) == {"format", "sha256", "source", "tree"} and doc["format"] == "knight-yaml-tree/1" and f"{doc['sha256']}.json" == path.name
        assert strings(doc["tree"]) and all(s.startswith("s:") for s in strings(doc["tree"]))


# --- the image: no parser, and one function that looks a text up ---------------------------------------------------------------

def body(name: str) -> str:
    return "\n".join(line for line in (FOLDER / name).read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("#"))


def test_the_image_fetches_and_installs_no_yaml_parser():
    lock = json.loads((FOLDER / "tool.lock").read_text(encoding="utf-8"))
    assert not [a["name"] for a in lock["artifacts"] if "yaml" in a["name"].lower() and not re.fullmatch(r"T\d{4}(\.\d{3})?\.yaml", a["name"])]
    code = body("Dockerfile")
    assert "powershell-yaml.0.4.12" not in code and "YamlDotNet" not in code
    # The one mention left is the manifest line the build empties, and only when it is there once.
    assert code.count("powershell-yaml") == 1
    assert "$old = \\\"RequiredModules   = @('powershell-yaml')\\\"; if ($t.Split($old).Count -ne 2) { throw" in code
    assert "$t.Replace($old, 'RequiredModules   = @()')" in code


def test_the_images_function_looks_a_text_up_by_its_hash_and_refuses_every_other():
    code = body("Knight-YamlTable.psm1")
    assert f"$Format = '{mod.FORMAT}'" in code and f"$MaxText = {mod.MAX_BYTES}" in code and "$Trees = '/opt/knight/yaml'" in code
    order = ["$Yaml.Length -gt $MaxText", "SHA256]::HashData($Bytes)", "[System.IO.File]::Exists($Path)", "throw 'knight-yaml: the text is none of the reviewed files'",
             "ConvertFrom-Json -AsHashtable", "$Doc['format'] -cne $Format -or $Doc['sha256'] -cne $Hash", "return Expand-KnightTree $Doc['tree']"]
    assert [code.index(part) for part in order] == sorted(code.index(part) for part in order)
    assert "Export-ModuleMember -Function ConvertFrom-Yaml" in code
    # What it gives back is what powershell-yaml gave: a plain hashtable, a generic list, and no wrapper on a list.
    assert "$Into = @{}" in code and "System.Collections.Generic.List[object]" in code and "return , $List" in code
    # It throws fixed words, never the text, and it runs nothing and reads nothing but its own folder.
    assert re.findall(r"throw (.)", code) == ["'"] * code.count("throw ")
    for word in ("Invoke-", "Import-Module", "Get-Content", "Add-Type", "iex"):
        assert word not in code, word


def test_the_selftest_holds_the_image_to_no_parser_the_edited_manifest_and_its_trees():
    code = body("selftest.ps1")
    verdict = code.index("if ($Failed.Count -gt 0)")
    for check in ("Test-That 'the image holds no YAML parser' ($Parsers.Count -eq 0)",
                  "Test-That 'the module manifest is the reviewed one, requiring no module'",
                  "Test-That 'the trees folder holds one tree for each reviewed file and no other' ($HaveTrees -ceq $WantTrees -and ",
                  "Test-That \"the stored tree $Name is its pin\"",
                  "Test-That 'a text one byte off a reviewed file is refused' $Refused",
                  "Test-That \"the module reads the allowlisted test $($Test['guid'])\""):
        assert check in code and code.index(check) < verdict, check
    # The module picks its tests with no regard to case, so the self-test counts an allowlisted guid by its hex digits in
    # lower case, and holds the one it finds to the allowlist's own spelling.
    assert "(\"$($_.auto_generated_guid)\".ToLowerInvariant() -creplace '[^0-9a-f]', '') -ceq ($Test['guid'] -creplace '[^0-9a-f]', '')" in code
    assert "$Hit.Count -eq 1 -and $Hit[0].auto_generated_guid -ceq $Test['guid']" in code
    # What a stored tree holds is what runs on a host, so the build holds each to its own hash, and this table is the
    # script's output: a tree edited by hand fails the build even where no repository check runs.
    [table] = re.findall(r"^\$TreePins = \[ordered\]@\{\n(.*?)^\}$", code, re.M | re.S)
    pins = dict(re.findall(r"^    '([0-9a-f]{64}\.json)' = '([0-9a-f]{64})'$", table, re.M))
    assert len(pins) == len(table.splitlines()) and pins == {name: hashlib.sha256(raw).hexdigest() for name, raw in mod.trees(REPO).items()}
    # The import that needs strict mode off comes after every check that runs under it.
    assert code.index("Set-StrictMode -Off") > code.index("$Refused\n") and code.count("Set-StrictMode") == 2
