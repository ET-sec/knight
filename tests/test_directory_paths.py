"""Knight's own reader of a collected directory (containers/directory-paths/).

The reader is loaded from its file and handed zips made here, or the bundled lab's own dataset, so no test needs Docker.
Each test failed before: there was no such folder.
"""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
from childenv import child_env
import imagescript
import yaml

from knight import findings, images, parse, parsers, profile, run, supply

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "containers/directory-paths"
LAB = ROOT / "lab" / "identity" / "bloodhound"
BASE = "S-1-5-21-1-2-3"


def _paths():
    return imagescript.load(FOLDER / "paths.py")


@pytest.fixture(scope="module")
def reader():
    return _paths()


def test_loading_the_script_leaves_nothing_in_its_build_folder(monkeypatch):
    """Failed before its fix: Python kept its compiled copy there, and Knight refuses a build folder that holds one, so a test that
    hashes the folder later in the same run would fail."""
    monkeypatch.setattr(sys, "dont_write_bytecode", False)
    _paths()
    assert not (FOLDER / "__pycache__").exists()


def packed(docs, names=None):
    """One zip of JSON files, the same bytes for the same files."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for n, doc in enumerate(docs):
            info = zipfile.ZipInfo(names[n] if names else f"{n}.json", (2026, 1, 1, 0, 0, 0))
            z.writestr(info, doc if isinstance(doc, bytes) else json.dumps(doc).encode(), zipfile.ZIP_DEFLATED)
    return out.getvalue()


def lab_zip():
    return packed([(LAB / f"{kind}.json").read_bytes() for kind in ("domains", "users", "groups", "computers")])


# How many of each kind stand beside the one domain in a directory of as many objects as the reader takes (paths.py MAX_OBJECTS).
MOST = {"users": 149_999, "groups": 10_000, "computers": 40_000}


def most_objects(part=1):
    """A made-up directory of MOST, or of one `part` of it, and how many of each kind it holds: forty members in each group and one group
    administering each computer. The live test reads it whole in the reader's container."""
    users, groups, computers = (n // part for n in MOST.values())
    docs = [
        [{"ObjectIdentifier": BASE, "Properties": {"name": "LAB.TEST"}}],
        [{"ObjectIdentifier": f"{BASE}-{100_000 + n}", "PrimaryGroupSID": f"{BASE}-513", "Properties": {"name": f"p{n}@lab.test", "enabled": True}} for n in range(users)],
        [{"ObjectIdentifier": f"{BASE}-{500_000 + n}", "Properties": {"name": f"g{n}"},
          "Members": [{"ObjectIdentifier": f"{BASE}-{100_000 + (n * 31 + k * 7) % users}", "ObjectType": "User"} for k in range(40)]} for n in range(groups)],
        [{"ObjectIdentifier": f"{BASE}-{600_000 + n}", "PrimaryGroupSID": f"{BASE}-515", "Properties": {"name": f"h{n}.lab.test"},
          "LocalAdmins": {"Results": [{"ObjectIdentifier": f"{BASE}-{500_000 + n % groups}", "ObjectType": "Group"}], "Collected": True, "FailureReason": None}}
         for n in range(computers)]]
    kinds = ("domains", "users", "groups", "computers")
    data = packed([json.dumps(file_of(kind, rows), separators=(",", ":")).encode() for kind, rows in zip(kinds, docs, strict=True)])
    return data, {"users": users, "groups": groups, "computers": computers}


def file_of(kind, rows, **meta):
    return {"data": rows, "meta": {"methods": 0, "type": kind, "count": len(rows), "version": 5, **meta}}


def user(rid, **more):
    return {"ObjectIdentifier": f"{BASE}-{rid}", "PrimaryGroupSID": f"{BASE}-513", "Properties": {"name": f"person-{rid}@lab.test", "enabled": True}, **more}


def group(sid, members, **more):
    return {"ObjectIdentifier": sid, "Members": [{"ObjectIdentifier": m, "ObjectType": "Base"} for m in members], "Properties": {"name": "a group"}, **more}


def computer(rid, admins, **more):
    return {"ObjectIdentifier": f"{BASE}-{rid}", "PrimaryGroupSID": f"{BASE}-515", "Properties": {"name": f"host-{rid}.lab.test"},
            "LocalAdmins": {"Results": [{"ObjectIdentifier": a, "ObjectType": "Base"} for a in admins], "Collected": True, "FailureReason": None}, **more}


def directory(users=(), groups=(), computers=(), domain=None, extra=()):
    domain = {"ObjectIdentifier": BASE, "Properties": {"name": "LAB.TEST"}, **(domain or {})}
    return packed([file_of("domains", [domain]), file_of("users", list(users)), file_of("groups", list(groups)), file_of("computers", list(computers)), *extra])


def lines(reader, data):
    *paths, end = reader.read(data, hashlib.sha256(data).hexdigest())
    assert all(p["line"] == "path" for p in paths) and end["line"] == "read" and end["paths"] == len(paths)
    return [(p["nodes"], p["edges"]) for p in paths], end


def stop(reader, data):
    with pytest.raises(reader.Stop) as caught:
        reader.read(data, hashlib.sha256(data).hexdigest())
    return caught.value.code


def test_the_labs_dataset_gives_its_one_path_by_ids_and_leaves_its_other_properties_named(reader):
    paths, end = lines(reader, lab_zip())
    lab = "S-1-5-21-1000000001-2000000002-3000000003"
    assert paths == [([f"{lab}-1103", "S-1-5-32-551", f"{lab}-1001"], ["MemberOf", "AdminTo"])]
    assert (end["users"], end["groups"], end["computers"], end["cut"], end["not_read"]) == (3, 3, 2, [], ["Properties"])
    assert {k: end[k] for k in reader.COUNTS[3:]} == dict.fromkeys(reader.COUNTS[3:], 0)


def test_the_made_up_directory_holds_as_many_objects_as_the_reader_takes_and_a_part_of_it_is_read(reader):
    assert sum(MOST.values()) + 1 == reader.MAX_OBJECTS
    data, counts = most_objects(part=100)
    paths, end = lines(reader, data)
    assert {k: end[k] for k in counts} == counts and (len(paths), end["cut"]) == (reader.PATHS, ["paths"])


def test_no_name_of_a_person_or_a_machine_is_printed(reader):
    data = lab_zip()
    said = json.dumps(reader.read(data, hashlib.sha256(data).hexdigest()))
    for word in ("svc-backup", "backup operators", "dc01", "lab.test", "alice", "bob"):
        assert word not in said, word


def test_groups_in_groups_and_a_computer_on_the_way_are_followed_by_the_shortest_road(reader):
    # 1101 is in group 1201, which is in 1202, an administrator of host 1001; host 1001's own account is in 1203, an
    # administrator of host 1002. 1101 also stands in a longer ring that leads back to 1201.
    data = directory([user(1101)], [group(f"{BASE}-1201", [f"{BASE}-1101", f"{BASE}-1204"]), group(f"{BASE}-1202", [f"{BASE}-1201"]),
                                    group(f"{BASE}-1203", [f"{BASE}-1001"]), group(f"{BASE}-1204", [f"{BASE}-1101", f"{BASE}-1202"])],
                     [computer(1001, [f"{BASE}-1202"]), computer(1002, [f"{BASE}-1203"])])
    paths, _ = lines(reader, data)
    ids = [[n.rsplit("-", 1)[1] for n in nodes] for nodes, _ in paths]
    assert ids == [["1101", "1201", "1202", "1001"], ["1101", "1201", "1202", "1001", "1203", "1002"]]
    assert paths[1][1] == ["MemberOf", "MemberOf", "AdminTo", "MemberOf", "AdminTo"]


@pytest.mark.parametrize(("admin", "who"), [
    (f"{BASE}-513", ["1101", "501"]),               # the primary group, which no Members list holds
    ("LAB.TEST-S-1-1-0", ["1101", "501"]),          # Everyone
    ("lab.test-S-1-5-11", ["1101"]),                # Authenticated Users, which the guest account is not one of
    (f"{BASE}-1101", ["1101"]),                     # the account itself
])
def test_an_administrator_that_holds_accounts_by_rule_is_not_missed(reader, admin, who):
    paths, _ = lines(reader, directory([user(1101), user(501)], [], [computer(1001, [admin])]))
    assert [nodes[0].rsplit("-", 1)[1] for nodes, _ in paths] == who


def test_the_newer_key_for_local_administrators_is_read_and_its_other_groups_are_named(reader):
    row = computer(1001, [])
    del row["LocalAdmins"]
    block = {"Collected": True, "FailureReason": None}
    row["LocalGroups"] = [{"ObjectIdentifier": f"{BASE}-1001-544", "Results": [{"ObjectIdentifier": f"{BASE}-1101", "ObjectType": "User"}], **block}]
    paths, end = lines(reader, directory([user(1101)], [], [row]))
    assert len(paths) == 1 and end["not_read"] == [] and end["admins_not_collected"] == 0
    row["LocalGroups"].append({"ObjectIdentifier": f"{BASE}-1001-555", "Results": [{"ObjectIdentifier": f"{BASE}-1101", "ObjectType": "User"}], **block})
    assert lines(reader, directory([user(1101)], [], [row]))[1]["not_read"] == ["LocalGroups"]


def test_every_relation_it_does_not_follow_is_named_where_the_data_fills_it_and_nowhere_else(reader):
    filled = [{"ObjectIdentifier": f"{BASE}-1101", "ObjectType": "User"}]
    for key in reader.NOT_READ:
        if key == "LocalGroups":
            continue
        for value in (filled, {"Results": filled, "Collected": True, "FailureReason": None}):
            assert lines(reader, directory([user(1101)], [], [computer(1001, [], **{key: value})]))[1]["not_read"] == [key]
        for value in ([], {}, None, {"Results": [], "Collected": True, "FailureReason": None}, {"Results": [], "Collected": False, "FailureReason": "denied"}):
            assert lines(reader, directory([user(1101)], [], [computer(1001, [], **{key: value})]))[1]["not_read"] == []
        # A mark of true or false is a relation too, and one a collector says it did not read is counted.
        assert lines(reader, directory([user(1101)], [], [computer(1001, [], **{key: True})]))[1]["not_read"] == [key]
        unseen = lines(reader, directory([user(1101)], [], [computer(1001, [], **{key: {"Results": [], "Collected": False, "FailureReason": "denied"}})]))[1]
        assert (unseen["relations_not_collected"], unseen["not_read"]) == (1, [])
    # The domain's own relations, and whole files.
    assert lines(reader, directory(domain={"Trusts": filled, "Links": filled}))[1]["not_read"] == ["Links", "Trusts"]
    assert lines(reader, directory(extra=[file_of("gpos", [{"a": 1}]), file_of("ous", [])]))[1]["not_read"] == ["gpos"]


@pytest.mark.parametrize(("where", "word"), [
    ({"UnconstrainedDelegation": True}, "UnconstrainedDelegation"),
    ({"Properties": {"enabled": True, "unconstraineddelegation": True}}, "UnconstrainedDelegation"),
    ({"Properties": {"enabled": True, "UnconstrainedDelegation": True}}, "UnconstrainedDelegation"),
    ({"Properties": {"enabled": True, "trustedtoauth": True}}, "TrustedToAuth"),
    ({"Properties": {"enabled": True, "dontreqpreauth": True}}, "DontReqPreauth"),
    ({"Properties": {"enabled": True, "hasspn": True}}, "HasSPN"),
    ({"Properties": {"enabled": True, "serviceprincipalnames": ["HTTP/x"]}}, "HasSPN"),
    ({"Properties": {"enabled": True, "description": "a line somebody wrote"}}, "Properties"),
])
def test_a_mark_of_a_way_in_is_named_on_an_account_and_on_a_computer(reader, where, word):
    """Red there: UnconstrainedDelegation was a key the reader knew and passed over, and
    no property but two was spoken of."""
    for data in (directory([user(1101, **where)]), directory([], [], [computer(1001, [], **where)])):
        end = lines(reader, data)[1]
        assert end["not_read"] == [word] and "somebody" not in json.dumps(end) and "HTTP" not in json.dumps(end)
    off = {k: ({p: (v if p == "enabled" else [] if isinstance(v, list) else False) for p, v in value.items()} if k == "Properties" else False) for k, value in where.items()}
    if word != "Properties":
        assert lines(reader, directory([user(1101, **off)]))[1]["not_read"] == []


def test_what_it_has_no_word_for_is_counted_and_never_quoted(reader):
    data = directory([user(1101, Whispers=[{"to": "a stranger"}])], [], [], extra=[file_of("secretsofpeople", [{"a": 1}])])
    _, end = lines(reader, data)
    assert end["unnamed"] == 2 and "hispers" not in json.dumps(end) and "secretsofpeople" not in json.dumps(end)


def test_what_nobody_collected_and_who_is_left_out_is_counted(reader):
    unseen = computer(1001, [], LocalAdmins={"Results": [], "Collected": False, "FailureReason": "ErrorAccessDenied"})
    bare = computer(1002, [])
    del bare["LocalAdmins"]
    off = user(1102, Properties={"name": "gone@lab.test", "enabled": False})
    gone = user(1103, IsDeleted=True)
    data = directory([user(1101), off, gone], [], [unseen, bare, computer(1003, [f"{BASE}-1102", f"{BASE}-1103", "S-1-5-21-9-9-9-500", "somebody"])])
    paths, end = lines(reader, data)
    assert paths == []
    assert (end["admins_not_collected"], end["disabled"], end["deleted"], end["other_domain"], end["unread_ids"]) == (2, 1, 1, 1, 1)
    assert "somebody" not in json.dumps(end) and end["undescribed_ids"] == 0


def test_an_administrator_the_data_does_not_describe_is_counted(reader):
    """Failed before: whoever signs in at the machine, or a group whose file is missing, was an id nobody
    reached, and nothing said so."""
    paths, end = lines(reader, directory([user(1101)], [group(f"{BASE}-1201", [])], [computer(1001, ["LAB.TEST-S-1-5-4", f"{BASE}-1299", f"{BASE}-1201", "LAB.TEST-S-1-1-0"])]))
    assert len(paths) == 1 and end["undescribed_ids"] == 2


def test_a_machines_own_accounts_have_a_count_of_their_own(reader):
    """Red before, where they counted as another domain's."""
    row = computer(1001, [])
    own = {"ObjectIdentifier": "S-1-5-21-7-7-7-500", "PrincipalName": "HOST\\Administrator"}
    row["LocalAdmins"].update(Results=[{"ObjectIdentifier": own["ObjectIdentifier"], "ObjectType": "LocalUser"}], LocalNames=[own])
    _, end = lines(reader, directory([], [], [row]))
    assert (end["local_accounts"], end["other_domain"]) == (1, 0) and "Administrator" not in json.dumps(end)
    row["LocalAdmins"]["LocalNames"] = []
    _, end = lines(reader, directory([], [], [row]))
    assert (end["local_accounts"], end["other_domain"]) == (0, 1)


@pytest.mark.parametrize("who", ["user", "a computer that is read later"])
def test_an_account_of_the_directory_on_the_list_of_local_names_keeps_its_path(reader, who):
    """Red there: the path was lost, and the account counted as the machine's own."""
    sid = f"{BASE}-1101"
    row = computer(1001, [sid])
    row["LocalAdmins"]["LocalNames"] = [{"ObjectIdentifier": sid, "PrincipalName": "HOST\\somebody"}]
    users, computers = ([user(1101)], [row]) if who == "user" else ([user(1102)], [row, computer(1101, [f"{BASE}-1102"])])
    paths, end = lines(reader, directory(users, [], computers))
    assert ["AdminTo"] * (1 if who == "user" else 2) in [edges for _nodes, edges in paths]
    assert end["local_accounts"] == 0


def test_an_account_whose_data_does_not_say_it_is_enabled_is_taken_so_and_counted(reader):
    """Failed before: it was taken as enabled in silence, and a computer's own word was not read."""
    host = computer(1001, [f"{BASE}-1101"], Properties={"name": "host", "enabled": False})
    paths, end = lines(reader, directory([user(1101, Properties={"name": "unsaid"})], [], [host]))
    assert len(paths) == 1 and (end["enabled_unsaid"], end["disabled_computers"], end["disabled"]) == (1, 1, 0)


def test_an_object_of_another_domain_is_counted_and_never_walked(reader):
    other = {"ObjectIdentifier": "S-1-5-21-9-9-9-1101", "PrimaryGroupSID": f"{BASE}-513", "Properties": {"enabled": True}}
    paths, end = lines(reader, directory([other], [], [computer(1001, [f"{BASE}-513"])]))
    assert paths == [] and (end["users"], end["other_domain"]) == (0, 1)


def test_a_walk_past_a_cap_is_cut_and_says_which(reader, monkeypatch):
    data = directory([user(n) for n in range(2001, 2006)], [], [computer(1001, [f"{BASE}-513"])])
    assert len(lines(reader, data)[0]) == 5
    monkeypatch.setattr(reader, "PATHS", 5)
    assert lines(reader, data)[1]["cut"] == []
    monkeypatch.setattr(reader, "PATHS", 4)
    paths, end = lines(reader, data)
    assert (len(paths), end["cut"]) == (4, ["paths"])
    monkeypatch.setattr(reader, "PATHS", 5)
    monkeypatch.setattr(reader, "LOOKS", 3)
    paths, end = lines(reader, data)
    assert (len(paths), end["cut"]) == (2, ["looks"])


@pytest.mark.parametrize(("groups", "found", "cut"), [(15, 1, []), (16, 0, ["hops"])])
def test_a_path_is_at_most_sixteen_steps_and_a_longer_road_is_said(reader, groups, found, cut):
    """Failed before: the longer road was dropped with `cut` null, which reads as walked whole."""
    ids = [f"{BASE}-{3000 + n}" for n in range(groups)] + [f"{BASE}-1101"]
    chain = [group(ids[n], [ids[n + 1]]) for n in range(groups)]
    paths, end = lines(reader, directory([user(1101)], chain, [computer(1001, [ids[0]])]))
    assert (len(paths), end["cut"]) == (found, cut)


def test_a_road_that_leads_back_past_the_last_step_is_no_cut(reader):
    # Sixteen steps to the account, and the group it stands in is also reached from one nearer: nobody new stands behind.
    ids = [f"{BASE}-{3000 + n}" for n in range(15)]
    chain = [group(ids[n], [ids[n + 1]]) for n in range(14)] + [group(ids[14], [f"{BASE}-1101", ids[3]])]
    assert lines(reader, directory([user(1101)], chain, [computer(1001, [ids[0]])]))[1]["cut"] == []


def test_two_caps_that_cut_are_both_named(reader, monkeypatch):
    ids = [f"{BASE}-{3000 + n}" for n in range(17)] + [f"{BASE}-1101"]
    chain = [group(ids[n], [ids[n + 1]]) for n in range(17)]
    monkeypatch.setattr(reader, "PATHS", 0)
    data = directory([user(1101)], chain, [computer(1001, [ids[0]]), computer(1002, [f"{BASE}-1101"])])
    assert lines(reader, data)[1]["cut"] == ["hops", "paths"]


def test_the_same_data_gives_the_same_lines_whatever_the_files_order_and_names(reader):
    docs = [(LAB / f"{kind}.json").read_bytes() for kind in ("domains", "users", "groups", "computers")]
    one, two = packed(docs), packed(docs[::-1], ["../../a", "/etc/b", "c", "users.json"])
    assert lines(reader, one) == lines(reader, two)
    # The mark some Windows tools write before a file's text is taken.
    assert lines(reader, packed([b"\xef\xbb\xbf" + d for d in docs])) == lines(reader, one)


def bad_json():
    domain = file_of("domains", [{"ObjectIdentifier": BASE, "Properties": {"name": "lab.test"}}])
    yield "no JSON", [domain, b"{"]
    yield "a list", [domain, []]
    yield "no meta", [domain, {"data": []}]
    yield "a count that lies", [domain, file_of("users", [], count=3)]
    yield "a version nobody read", [domain, file_of("users", [], version=9)]
    yield "a version that is no number", [domain, file_of("users", [], version="5")]
    yield "a key twice", [domain, b'{"data": [], "data": [], "meta": {"type": "users", "count": 0, "version": 5}}']
    yield "no number", [domain, b'{"data": [], "meta": {"type": "users", "count": NaN, "version": 5}}']
    yield "a row that is no object", [domain, file_of("users", ["x"])]
    yield "nested past any reader", [domain, b"[" * 200_000]
    yield "bytes that are no text", [domain, b"\xff\xfe\x00"]
    yield "an account twice", [domain, file_of("users", [user(1101), user(1101)])]
    yield "an id that is no text", [domain, file_of("users", [user(1101, ObjectIdentifier=7)])]
    yield "an administrator that is no text", [domain, file_of("computers", [computer(1001, [["x"]])])]
    yield "members that are no list", [domain, file_of("groups", [group(f"{BASE}-1201", [], Members="x")])]


@pytest.mark.parametrize("docs", [pytest.param(docs, id=name) for name, docs in bad_json()])
def test_a_file_that_is_not_a_collectors_ends_the_whole_run(reader, docs):
    assert stop(reader, packed(docs)) == 42


def test_the_other_stops_each_have_their_own_exit(reader, monkeypatch):
    whole = lab_zip()
    with pytest.raises(reader.Stop) as caught:
        reader.read(whole, "0" * 64)
    assert caught.value.code == 40
    assert stop(reader, b"no zip") == stop(reader, packed([])) == stop(reader, whole[:-40]) == 41
    assert stop(reader, packed([file_of("users", [])])) == 43
    domain = {"ObjectIdentifier": BASE, "Properties": {"name": "lab.test"}}
    assert stop(reader, packed([file_of("domains", [domain, dict(domain, ObjectIdentifier="S-1-5-21-7-7-7")])])) == 43
    assert stop(reader, packed([file_of("domains", [dict(domain, ObjectIdentifier="S-1-5-21-7")])])) == 43
    assert stop(reader, packed([file_of("domains", [domain])] * (reader.MAX_FILES + 1))) == 44
    for cap, low in (("MAX_UNPACKED", 100), ("MAX_OBJECTS", 3), ("MAX_EDGES", 2), ("MAX_ZIP", 50)):
        with monkeypatch.context() as patch:
            patch.setattr(reader, cap, low)
            assert stop(reader, whole) == 44, cap


def test_a_relation_nested_past_pythons_own_limit_ends_the_run_with_the_word_for_its_form(reader):
    # Failed before: the file parsed, and the look into what it holds ended in a traceback and exit 1, which has no sentence.
    deep = []
    for _ in range(900):
        deep = {"Results": deep or [1]}
    assert stop(reader, directory([user(1101, Aces=deep)])) == 42


def test_a_zip_that_says_a_small_size_and_unpacks_to_a_large_one_is_read_to_the_cap_alone(reader, monkeypatch):
    monkeypatch.setattr(reader, "MAX_UNPACKED", 4096)
    data = packed([b"0" * 10_000_000])
    assert len(data) < 20_000 and stop(reader, data) == 44


def test_the_script_prints_lines_or_one_fixed_word(tmp_path):
    data = lab_zip()
    pin = hashlib.sha256(data).hexdigest()

    def run(sent, *words):
        return subprocess.run([sys.executable, "-B", str(FOLDER / "paths.py"), *words], input=sent, capture_output=True, timeout=60, cwd=tmp_path,
                              env=child_env(tmp_path), check=False)

    good = run(data, "--goal", "computer_admin", "--data-sha256", pin)
    assert (good.returncode, good.stderr) == (0, b"")
    assert [json.loads(line)["line"] for line in good.stdout.splitlines()] == ["path", "read"] and good.stdout.endswith(b"\n")
    bad = run(data + b"x", "--goal", "computer_admin", "--data-sha256", pin)
    assert (bad.returncode, bad.stdout, bad.stderr) == (40, b"", b"pin\n")
    for words in ((), ("--goal", "everything", "--data-sha256", pin), ("--goal", "computer_admin", "--data-sha256", pin.upper()),
                  ("--goal", "computer_admin", "--data-sha256", pin, "--more")):
        assert run(data, *words).returncode == 2, words
    assert list(tmp_path.iterdir()) == []


def test_the_reader_opens_no_file_no_socket_and_starts_no_program():
    text = (FOLDER / "paths.py").read_text(encoding="utf-8")
    imports = [line for line in text.splitlines() if line.startswith(("import ", "from "))]
    assert imports == ["from __future__ import annotations", "import hashlib", "import io", "import json", "import re", "import sys", "import zipfile",
                       "from collections import deque", "from typing import Any, NoReturn"]
    for word in ("extract", " open(", "exec(", "eval(", "__import__"):
        assert word not in text, word


def test_the_image_is_the_pinned_python_with_the_reader_and_the_wrapper_and_fetches_nothing():
    text = [line for line in supply._logical_lines((FOLDER / "Dockerfile").read_text(encoding="utf-8")) if line and not line.startswith("#")]
    froms = [line.split(" ")[1] for line in text if line.startswith("FROM ")]
    other = [[line.split(" ")[1] for line in supply._logical_lines((ROOT / name / "Dockerfile").read_text(encoding="utf-8")) if line.startswith("FROM ")]
             for name in ("containers/zeek", "containers/replay")]
    assert froms == [other[0][0], other[1][-1]] and all(supply.DIGEST_REF.fullmatch(f) for f in froms)
    assert [line for line in text if line.startswith(("COPY ", "ADD "))] == [
        "COPY wrapper/ ./", "COPY --from=wrapper --chmod=0555 /out/knight-wrapper /usr/local/bin/knight-wrapper",
        "COPY --chmod=0555 paths.py /opt/knight/paths.py"]
    assert text[-2:] == ["USER 65534:65534", 'ENTRYPOINT ["/opt/knight/paths.py"]'] and "directory-paths" in images.WRAPPED
    assert not [line for line in text if "http" in line or "pip install" in line]


def test_nothing_of_it_is_called_bloodhound():
    """The reader is never called BloodHound. Its own texts name that tool only to say it is not it."""
    for path in (FOLDER / "paths.py", FOLDER / "Dockerfile"):
        flat = " ".join(path.read_text(encoding="utf-8").replace("\n#", "\n").split())
        assert flat.count("BloodHound") == flat.count("not BloodHound") + flat.count("as BloodHound does"), path
    assert yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]["bloodhound"]["status"] == "proposed"


# --- the parser, the profile and the record ---------------------------------------------------------------------------


def parsed(reader, data):
    """The reader's own lines as the image prints them, through the one parser that reads them."""
    said = reader.read(data, hashlib.sha256(data).hexdigest())
    return parsers.parse("directory_paths_v1", "".join(json.dumps(line, separators=(",", ":")) + "\n" for line in said).encode())


def test_the_parser_knows_the_readers_own_words_and_caps_and_no_other(reader):
    assert (reader.FORMAT, reader.PATHS, reader.MAX_HOPS) == (parse.DIRECTORY_FORMAT, parse.DIRECTORY_PATHS_MAX, parse.DIRECTORY_HOPS_MAX)
    words = {*reader.OTHER_FILES, *reader.NOT_READ, *reader.NAMED_PROPERTIES.values(), reader.REST}
    assert words == set(parse.DIRECTORY_NOT_READ) and len(words) == len(parse.DIRECTORY_NOT_READ)
    assert reader.COUNTS == parse.DIRECTORY_COUNTS and not set(reader.KNOWN) & words - {"Properties"}
    data = directory()
    (end,) = reader.read(data, hashlib.sha256(data).hexdigest())
    assert tuple(end) == parse.DIRECTORY_READ_KEYS


def test_the_labs_path_is_a_record_and_the_last_record_says_what_was_not_read(reader):
    path, end = parsed(reader, lab_zip())
    lab = "S-1-5-21-1000000001-2000000002-3000000003"
    assert (path["line"], path["nodes"], path["edges"], path["basis"]) == ("path", [f"{lab}-1103", "S-1-5-32-551", f"{lab}-1001"], ["MemberOf", "AdminTo"], {"nodes": "derived"})
    assert (end["line"], end["paths"], end["users"], end["not_read"]) == ("read", 1, 3, ["Properties"])
    assert set(path) == set(end) == set(parsers.REGISTRY["directory_paths_v1"].fields)
    # The answer key's one path, by the names the operator's own files hold for those ids.
    key = yaml.safe_load((ROOT / "lab" / "answers" / "identity.yaml").read_text(encoding="utf-8"))
    (row,) = key["paths"]
    names = {o["ObjectIdentifier"].rsplit("lab.test-", 1)[-1]: o["Properties"]["name"]
             for kind in ("users", "groups", "computers") for o in json.loads((LAB / f"{kind}.json").read_text(encoding="utf-8"))["data"]}
    assert [names[n] for n in path["nodes"]] == [row["from"], row["member_of"], row["to"]] and path["edges"][-1] == row["edge"]
    assert (row["tool"], row["basis"]) == ("directory-paths", "derived")


GOOD_PATH = {"format": "knight-directory-paths/1", "line": "path", "nodes": [f"{BASE}-1101", "S-1-5-32-551", f"{BASE}-1001"], "edges": ["MemberOf", "AdminTo"]}
GOOD_END = {"format": "knight-directory-paths/1", "line": "read", "paths": 1, "cut": [], "users": 1, "groups": 1, "computers": 1,
            **dict.fromkeys(parse.DIRECTORY_COUNTS[3:], 0), "not_read": ["Aces", "gpos"]}


def out(*rows):
    return "".join((r if isinstance(r, str) else json.dumps(r)) + "\n" for r in rows).encode()


@pytest.mark.parametrize("rows", [
    pytest.param([GOOD_PATH], id="no last line"),
    pytest.param([GOOD_END, GOOD_PATH], id="a line after the last"),
    pytest.param([GOOD_PATH, {**GOOD_END, "paths": 0}], id="a count that hides a path"),
    pytest.param([GOOD_PATH, GOOD_PATH, {**GOOD_END, "paths": 2}], id="one path twice"),
    pytest.param([{**GOOD_PATH, "nodes": ["svc-backup@lab.test", *GOOD_PATH["nodes"][1:]]}, GOOD_END], id="a name"),
    pytest.param([{**GOOD_PATH, "nodes": ["S-1-5-32-551", f"{BASE}-1201", f"{BASE}-1001"]}, GOOD_END], id="a path from no account"),
    pytest.param([{**GOOD_PATH, "nodes": [f"{BASE}-1101", f"{BASE}-1201", "S-1-5-32-551"]}, GOOD_END], id="a path to no computer"),
    pytest.param([{**GOOD_PATH, "nodes": [f"{BASE}-1101", f"{BASE}-1201", f"{BASE}-1101"]}, GOOD_END], id="a ring"),
    pytest.param([{**GOOD_PATH, "nodes": [f"{BASE}-1101", "S-1-5-21-9-9-9-1201", f"{BASE}-1001"]}, GOOD_END], id="two domains"),
    pytest.param([{**GOOD_PATH, "edges": ["AdminTo", "MemberOf"]}, GOOD_END], id="no administrator at the end"),
    pytest.param([{**GOOD_PATH, "edges": ["GenericAll", "AdminTo"]}, GOOD_END], id="a step nobody follows"),
    pytest.param([{**GOOD_PATH, "edges": ["AdminTo"]}, GOOD_END], id="a step short"),
    pytest.param([{**GOOD_PATH, "name": "svc-backup"}, GOOD_END], id="a key of its own"),
    pytest.param([GOOD_PATH, {**GOOD_END, "not_read": ["gpos", "Aces"]}], id="words out of order"),
    pytest.param([GOOD_PATH, {**GOOD_END, "not_read": ["Aces", "Aces"]}], id="a word twice"),
    pytest.param([GOOD_PATH, {**GOOD_END, "not_read": ["the domain is safe"]}], id="a word of its own"),
    pytest.param([GOOD_PATH, {**GOOD_END, "users": -1}], id="a count below none"),
    pytest.param([GOOD_PATH, {**GOOD_END, "users": True}], id="a count that is no number"),
    pytest.param([GOOD_PATH, {**GOOD_END, "cut": ["bored"]}], id="a cut of its own"),
    pytest.param([GOOD_PATH, {**GOOD_END, "cut": None}], id="a cut that says nothing"),
    pytest.param([GOOD_PATH, {**GOOD_END, "cut": ["paths", "hops"]}], id="cuts out of order"),
    pytest.param([{**GOOD_PATH, "format": "bloodhound/1"}, GOOD_END], id="another format"),
    pytest.param([GOOD_PATH, json.dumps(GOOD_END)[:-1] + ', "users": 0}'], id="a key twice"),
    pytest.param([], id="nothing"),
])
def test_the_parser_refuses_the_whole_output_and_quotes_nothing(rows):
    assert len(parsers.parse("directory_paths_v1", out(GOOD_PATH, GOOD_END))) == 2
    with pytest.raises(parse.ParseError) as caught:
        parsers.parse("directory_paths_v1", out(*rows))
    for word in ("svc-backup", "GenericAll", "safe", "bored", "bloodhound"):
        assert word not in str(caught.value)


def test_more_paths_than_the_reader_prints_are_refused():
    rows = [{**GOOD_PATH, "nodes": [f"{BASE}-{n}", "S-1-5-32-551", f"{BASE}-1001"]} for n in range(2000, 2000 + parse.DIRECTORY_PATHS_MAX + 1)]
    assert len(parsers.parse("directory_paths_v1", out(*rows[:-1], {**GOOD_END, "paths": len(rows) - 1}))) == len(rows)
    with pytest.raises(parse.ParseError, match="more than"):
        parsers.parse("directory_paths_v1", out(*rows, {**GOOD_END, "paths": len(rows)}))


def test_the_profile_reads_one_pinned_file_with_no_network_and_sends_nothing(reader):
    prof = profile.load("identity", "directory-paths")
    assert (prof.tool_class, prof.no_network, prof.binary, prof.data["build"], prof.data["parser"]) == (
        "analyze", True, "/opt/knight/paths.py", "directory-paths", "directory_paths_v1")
    assert prof.data["inputs"]["data"] == {"type": "sha256", "max_bytes": reader.MAX_ZIP}
    assert prof.data["capabilities"] == [] and "egress_port" not in prof.data and "image" not in prof.data and "credential_delivery" not in prof.data
    pin = hashlib.sha256(b"a zip").hexdigest()
    argv = prof.argv({"data": pin}, {})
    assert argv == ["directory-paths", "--goal", reader.GOAL, "--data-sha256", pin]
    # Room for every path the reader prints, each as long as it can be.
    longest = {**GOOD_PATH, "nodes": ["S-1-5-21-" + "-".join(["4294967295"] * 4)] * (reader.MAX_HOPS + 1), "edges": ["MemberOf"] * reader.MAX_HOPS}
    assert reader.PATHS * (len(json.dumps(longest)) + 1) + 4096 < prof.output_manifest["paths.jsonl"]
    assert prof.may_be_empty == frozenset() and prof.data["estimate"]["requests_at_least"] == {"computer_admin": 0}


def test_the_catalog_lists_it_as_knights_own_and_current_and_leaves_bloodhound_proposed():
    tools = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]
    mine = tools["directory-paths"]
    assert (mine["lanes"], mine["class"], mine["status"], mine["origin"], mine["code"]) == (["identity"], "analyze", "current", "in_house", "directory-paths/")
    assert "is not BloodHound" in mine["notes"] and "unconstrained delegation among them" in mine["notes"]
    assert tools["bloodhound"]["status"] == "proposed" and not list((ROOT / "profiles").rglob("bloodhound*"))


def test_a_done_call_prints_its_paths_and_always_what_was_not_read(reader):
    data = directory([user(1101)], [group(f"{BASE}-513", [])], [computer(1001, [f"{BASE}-513"], Sessions={"Results": [{"UserSID": "x"}], "Collected": True, "FailureReason": None})])
    result = run.Result("done", {}, directory_paths=parsed(reader, data))
    assert run.key_lines(result) == [
        "1 path to a computer as its administrator, worked out from the collected data and none tried; "
        "one through a group that holds every account of a kind is a finding, see knight findings",
        f"  {BASE}-1101 MemberOf {BASE}-513 AdminTo {BASE}-1001",
        "not read, though the data holds it: Sessions. Only group membership and local administrators were followed, so an account with no path here is not shown to be safe"]
    # No path at all is the reading that must not say safe.
    bare = computer(1001, [])
    del bare["LocalAdmins"]
    none = run.key_lines(run.Result("done", {}, directory_paths=parsed(reader, directory([user(1101)], [], [bare]))))
    assert none[0].startswith("0 paths") and "not shown to be safe" in none[1]
    assert none[2] == "left out: 1 computers whose local administrators were not collected"


def test_a_long_list_is_cut_on_the_screen_and_says_how_many_more(reader, monkeypatch):
    data = directory([user(n) for n in range(2000, 2030)], [], [computer(1001, [f"{BASE}-513"])])
    lines_said = run.key_lines(run.Result("done", {}, directory_paths=parsed(reader, data)))
    assert lines_said[0].startswith("30 paths") and lines_said[run.DIRECTORY_SHOWN + 1] == "  and 10 more in the run record"
    monkeypatch.setattr(reader, "PATHS", 3)
    assert "so there are more" in run.key_lines(run.Result("done", {}, directory_paths=parsed(reader, data)))[0]
    assert set(run.DIRECTORY_CUT_WORDS) == set(parse.DIRECTORY_CUTS)


def test_a_longer_road_and_a_delegation_nobody_followed_are_said_on_the_screen(reader):
    """Failed before: the first line read as walked whole and the second as nothing left out."""
    ids = [f"{BASE}-{3000 + n}" for n in range(16)] + [f"{BASE}-1101"]
    chain = [group(ids[n], [ids[n + 1]]) for n in range(16)]
    said = run.key_lines(run.Result("done", {}, directory_paths=parsed(reader, directory([user(1101)], chain, [computer(1001, [ids[0]], UnconstrainedDelegation=True)]))))
    assert said[0].startswith("0 paths") and said[0].endswith("a road longer than 16 steps was not followed, so there may be more")
    assert said[1].startswith("not read, though the data holds it: UnconstrainedDelegation. ")


def test_every_count_has_words_of_its_own_and_one_that_is_none_is_not_said():
    assert {*run.DIRECTORY_COUNT_WORDS, *run.DIRECTORY_TAKEN_WORDS} == set(parse.DIRECTORY_COUNTS[3:])
    everything = parsers.parse("directory_paths_v1", out(GOOD_PATH, {**GOOD_END, **dict.fromkeys(parse.DIRECTORY_COUNTS[3:], 7)}))
    said = run.key_lines(run.Result("done", {}, directory_paths=everything))
    assert said[-2].startswith("left out: ") and said[-1].startswith("taken in: ") and (said[-2] + said[-1]).count("7 ") == len(parse.DIRECTORY_COUNTS[3:])
    assert not [line for line in run.key_lines(run.Result("done", {}, directory_paths=parsers.parse("directory_paths_v1", out(GOOD_PATH, GOOD_END)))) if line.startswith(("left", "taken"))]


def test_each_stop_of_the_reader_has_a_sentence_of_its_own(reader):
    for code in reader.STOPS:
        reason, failed = run._exit_reason(code, None, {}, None, {}, True, "directory-paths")
        assert reason.startswith(f"tool exited with {code} (") and failed == "tool_exit", code
        # Another tool's same number keeps its own words.
        assert run._exit_reason(code, None, {}, None, {}, True, "nmap")[0] == f"tool exited with {code}"


def test_the_records_field_reaches_the_run_record_and_one_reading_of_the_identity_lane():
    assert parsers.REGISTRY["directory_paths_v1"].record_field == "directory_paths"
    assert "directory_paths" in run.ROUTED_FIELDS and "directory_paths" in run._BRANCHED
    readings = [(lane, row) for lane in findings.LANES for row in (findings.LANES[lane], *findings.EXTRA_READINGS.get(lane, ()))]
    assert [(lane, dict(row.parsers)) for lane, row in readings if row.field == "directory_paths"] == [("identity", {"directory-paths": "directory_paths_v1"})]
