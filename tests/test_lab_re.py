"""lab/re holds the sources of the reverse engineering lab binaries, never the binaries.

One small C program has a heap overflow planted in copy_record; its patched twin is the same source built with
KNIGHT_FIXED, and a MinGW build of it is a PE. lab/re/build.sh builds all six in a pinned toolchain image with no
network, and lab/re/manifest.json records their hashes. These tests read the files only and need no docker; the
rebuild itself is build.sh --check.
"""

import json
import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
LAB = REPO / "lab" / "re"
SOURCE = LAB / "src" / "heapbox.c"


def test_manifest_reads_and_holds_six_unique_binaries():
    doc = json.loads((LAB / "manifest.json").read_text(encoding="utf-8"))
    assert doc["format"] == "knight-lab-re/1"
    assert doc["source_date_epoch"] == 1764547200
    binaries = doc["binaries"]
    assert len(binaries) == 6
    assert len({b["name"] for b in binaries}) == 6
    for b in binaries:
        assert re.fullmatch(r"[0-9a-f]{64}", b["sha256"]), b["name"]
        assert b["planted_offset"] is None or re.fullmatch(r"0x[0-9a-f]+", b["planted_offset"]), b["name"]
    # Only the unstripped planted ELFs name where copy_record sits; the fixed, stripped and PE builds carry null.
    placed = sorted(b["name"] for b in binaries if b["planted_offset"] is not None)
    assert placed == ["heapbox-aarch64-linux-gnu", "heapbox-x86_64-linux-gnu"]
    for b in binaries:
        if b["planted_offset"] is not None:
            assert (b["format"], b["variant"], b["stripped"]) == ("elf", "planted", False)


def test_the_fix_is_one_guarded_bounds_check():
    text = SOURCE.read_text(encoding="utf-8")
    assert text.count("KNIGHT_FIXED") == 1
    assert text.count("#ifdef KNIGHT_FIXED") == 1
    # The guarded block sits between copy_record's opening brace and the closing brace of its body.
    start = text.index("void copy_record(")
    body_open = text.index("{", start)
    body_close = text.index("\n}", body_open)
    guard = text.index("#ifdef KNIGHT_FIXED")
    assert body_open < guard < body_close
    assert text.index("#endif", guard) < body_close


def test_heapbox_calls_nothing_that_runs_or_opens():
    text = SOURCE.read_text(encoding="utf-8")
    for word in ("system(", "exec", "popen(", "socket(", "fopen(", "open(", "http", "://"):
        assert word not in text, word


def test_build_runs_with_no_network_and_a_fixed_epoch():
    build = (LAB / "build.sh").read_text(encoding="utf-8")
    runs = [line for line in build.splitlines() if "docker run" in line]
    assert runs and all("--network none" in line for line in runs)
    assert "SOURCE_DATE_EPOCH=1764547200" in build
    makefile = (LAB / "Makefile").read_text(encoding="utf-8")
    for flag in ("-ffile-prefix-map", "--build-id=sha1", "--no-insert-timestamp"):
        assert flag in makefile, flag


def test_no_binary_is_committed_under_lab_re():
    names = subprocess.run(["git", "ls-files", "lab/re"], cwd=REPO, check=True, capture_output=True,
                           text=True).stdout.split()
    assert names, "git ls-files lab/re lists nothing"
    for name in names:
        path = REPO / name
        assert path.stat().st_size <= 64 * 1024, name
        head = path.read_bytes()[:4]
        assert not head.startswith(b"\x7fELF") and not head.startswith(b"MZ"), name


# The binaries' hashes rest on the toolchain's pins, and no repository check holds apt pins
# or the snapshot, so this test does. It took any digest of debian:trixie-slim, so a Dependabot bump of the
# base went green and moved the bytes. manifest.json records the base and the snapshot beside the hashes they made,
# and the Dockerfile is held equal to them. Its L2: a sources file in the newer form spells the switch `Trusted: yes`.
def test_the_toolchain_is_the_base_and_snapshot_the_manifest_records_with_every_package_pinned_and_signed():
    text = (LAB / "toolchain" / "Dockerfile").read_text(encoding="utf-8")
    doc = json.loads((LAB / "manifest.json").read_text(encoding="utf-8"))
    rebuild = "rebuild with lab/re/build.sh, then record the base, the snapshot and the six hashes together"
    lines = text.splitlines()
    froms = [line for line in lines if line.startswith("FROM ")]
    assert re.fullmatch(r"debian:trixie-\d{8}-slim@sha256:[0-9a-f]{64}", doc["base"]) and re.fullmatch(r"\d{8}T\d{6}Z", doc["snapshot"])
    assert froms == [f"FROM {doc['base']}"], f"the Dockerfile's base is not the one lab/re/manifest.json records; {rebuild}"
    snapshots = set(re.findall(r"snapshot\.debian\.org/archive/debian/(\d{8}T\d{6}Z)", text))
    assert snapshots == {doc["snapshot"]}, f"the Dockerfile's snapshot is not the one lab/re/manifest.json records; {rebuild}"
    # One sources file, one source in it, checked against the base's own keyring, and no switch that lets apt take an
    # unsigned index, however it is spelt.
    assert set(re.findall(r"/etc/apt/sources\.list[^\s'\"]*", text)) == {"/etc/apt/sources.list.d/debian.sources"}
    assert text.count("> /etc/apt/sources.list.d/debian.sources") == 1 and "deb http" not in text
    written = re.findall(r"printf '(Types: [^']*)'", text)
    assert len(written) == 1 and written[0].count("URIs: ") == 1 and "URIs: http://%s/" in written[0], written
    assert "Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg" in text
    flat = re.sub(r"[\s_-]", "", text.lower())
    # Trusted with any value: apt takes `true` as well as `yes`.
    assert not re.search(r"trusted[:=]", flat), "a sources line marks a source trusted"
    for word in ("allowunauthenticated", "allowinsecurerepositories",
                 "allowdowngradetoinsecurerepositories", "forceyes"):
        assert word not in flat, word
    # Every package an apt-get install names carries its exact version.
    joined = text.replace("\\\n", " ")
    named = [word for install in re.findall(r"apt-get install ([^&\n]*)", joined) for word in install.split() if not word.startswith("-")]
    assert len(named) == 8 and all(re.fullmatch(r"[a-z0-9][a-z0-9.+-]*=[0-9][0-9A-Za-z.+:~-]*", word) for word in named), named
    assert "USER 65534:65534" in lines


# One kind of machine builds. The six hashes were shown on arm64, and an amd64 host
# may link another build of the C library into its native programs, so the image, the run and the Makefile are arm64
# alone, and CI's rebuild runs on an arm64 runner.
def test_lab_re_builds_on_arm64_alone():
    build = (LAB / "build.sh").read_text(encoding="utf-8")
    docker = [line for line in build.splitlines() if line.startswith("docker ")]
    assert [line.split()[1] for line in docker] == ["build", "run"]
    assert all(line.split()[2:4] == ["--platform", "linux/arm64"] for line in docker), docker
    dockerfile = (LAB / "toolchain" / "Dockerfile").read_text(encoding="utf-8")
    assert '[ "$(dpkg --print-architecture)" = arm64 ] ||' in dockerfile and "aarch64-linux-gnu" not in dockerfile
    makefile = (LAB / "Makefile").read_text(encoding="utf-8")
    assert "ifneq ($(shell dpkg --print-architecture),arm64)\n$(error " in makefile
    # As programs, by word: one of the six files is heapbox-aarch64-linux-gnu-stripped.
    assert not re.search(r"aarch64-linux-gnu-(gcc|strip)\b", makefile), makefile
    # The daily scan builds it on an arm64 runner, so the folder names that platform in its own file.
    assert (LAB / "toolchain" / "platform").read_text(encoding="utf-8") == "linux/arm64\n"
