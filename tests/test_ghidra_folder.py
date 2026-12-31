"""The ghidra build folder, held without a build (milestone M7).

Ghidra's release carries one zip and no signature, so its trust row is kind none and the folder is held by its pins
alone: each file the build fetches is one ADD --checksum line whose address and SHA-256 are an artifact
of containers/ghidra/tool.lock, every RUN runs with no network, and every base is pinned by digest. The tests below hold the real
folder to supply.pin_problems, the last stage to the Java Development Kit (JDK) base with nothing installed on it, the
toolchain to the stage that builds the arm64 natives, and the decompile check to one line of two counts. What only a
build or a run can show, on either architecture, is in containers/ghidra/README.md under what is owed.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import importlib.util
import json
import math
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import ModuleType

import bigelf
import fakebackend
import ghidragauge
import program_cases
import pytest
import yaml

from knight import container, images, kb, layout, parse, profile, supply

REPO = Path(__file__).resolve().parents[1]
FOLDER = REPO / "containers/ghidra"
GHIDRA_ZIP = "ghidra_12.2_PUBLIC_20261016.zip"
GHIDRA_SHA = "2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67"
GRADLE_ZIP = "gradle-9.9.4-bin.zip"
GRADLE_SHA = "b2e9488498a2495d12f499d55c9a16fc48b1961ef051d384e13276e333de9f9b"
GRADLE_ASC_SHA = "7a07590a1bf2663451b3d2b06423fc5e2a88fb292e736b820808767696d07c65"
GUAVA = "guava-33.7.2-jre.jar"
GUAVA_SHA = "b530942257fb935f8b2cfaa5f8eb5bd59c555fd8e8d01b8ce98912e077ea606c"
# The one step of the last stage: two packages of the base go.
PURGE = 'RUN --network=none ["dpkg", "--purge", "--force-depends", "--force-remove-essential", "login", "passwd"]'
# Gradle's current key and the subkey that signs its releases, by the fingerprints on Gradle's own page,
# https://gradle.org/keys/ (read 2026-12-22).
GRADLE_FINGERPRINT = "EA96F38569C044AAEF7FCF732887F479B0B9771A"
GRADLE_SUB_FINGERPRINT = "F3FF33E96F18AA62DD580F9651FBF517CE6D6B80"
GRADLE_KEYS_PAGE = "https://gradle.org/keys/"
# gpgv's whole status line for 9.9.4's signature: the subkey, the day and second it was made, and the primary key.
GRADLE_VALID = f"[GNUPG:] VALIDSIG {GRADLE_SUB_FINGERPRINT} 2026-12-10 1796910504 0 4 0 1 10 00 {GRADLE_FINGERPRINT}"
JDK = "eclipse-temurin:25-jdk-noble@sha256:4b8048a40721206a8880e8cd3a6a699fb3d94be4afb5c8ff587bbd8b303149a1"
TOOLCHAIN = "buildpack-deps:noble@sha256:a0d10ee2f90330d0edd3cd4031828cae6c68b40b1b735b015e99481dcf91a2bb"
COUNTS = 'System.out.println(String.format("knight-decompile ok=%d failed=%d", ok, failed));'


def row() -> supply.TrustRow:
    [found] = [r for r in supply.trust_rows(REPO) if r.tool == "ghidra"]
    return found


def stages() -> dict[str, list[str]]:
    """The Dockerfile's instructions by stage, each stage's FROM line first; the last stage has no name and is "".
    No instruction is continued onto a second line, which supply.pin_problems refuses, so a line is an instruction."""
    found: dict[str, list[str]] = {}
    lines = [line for line in (FOLDER / "Dockerfile").read_text(encoding="utf-8").splitlines()
             if line and not line.startswith("#")]
    name = ""
    for line in lines:
        if line.startswith("FROM "):
            name = line.partition(" AS ")[2]
            assert name not in found, line
            found[name] = []
        found[name].append(line)
    return found


# --- the pins ---------------------------------------------------------------------------------------------------------

def test_the_folder_agrees_with_its_lock_and_its_trust_row():
    assert supply.pin_problems(FOLDER, supply.read_lock("ghidra", REPO), row()) == []


def test_a_build_that_copies_its_zips_and_installs_by_apt_get_is_refused(tmp_path):
    """The form the first ghidra image took: zips copied from artifacts/, a compiler from apt-get. Kind none refuses it
    in eight ways, so that image could never install."""
    old = tmp_path / "ghidra"
    old.mkdir()
    (old / "Dockerfile").write_text(
        f"FROM {JDK} AS unpack\n"
        f"COPY artifacts/{GHIDRA_ZIP} /tmp/ghidra.zip\n"
        f"COPY artifacts/{GRADLE_ZIP} /tmp/gradle.zip\n"
        "RUN unzip -q /tmp/ghidra.zip -d /opt\n"
        f"FROM {JDK}\n"
        "RUN apt-get install -y --no-install-recommends \\\n"
        "    gcc g++ make unzip\n", encoding="utf-8")
    found = supply.pin_problems(old, supply.read_lock("ghidra", REPO), row())
    assert len(found) == 8, found
    for start in (f"containers/ghidra/tool.lock: artifact {GHIDRA_ZIP} is fetched by 0 ADD lines",
                  f"containers/ghidra/tool.lock: artifact {GRADLE_ZIP} is fetched by 0 ADD lines",
                  f"containers/ghidra/tool.lock: artifact {GRADLE_ZIP}.asc is fetched by 0 ADD lines",
                  f"containers/ghidra/tool.lock: artifact {GUAVA} is fetched by 0 ADD lines",
                  "containers/ghidra/Dockerfile:6: a continued line",
                  "containers/ghidra/Dockerfile: RUN fetches during the build (apt-get)"):
        assert len([f for f in found if f.startswith(start)]) == 1, (start, found)
    assert len([f for f in found if f.startswith("containers/ghidra/Dockerfile: a RUN without --network=none")]) == 2, found


def test_the_lock_names_ghidra_12_2_gradle_9_9_4_and_guava_33_7_2_by_hash():
    entry = supply.read_lock("ghidra", REPO)
    assert (entry["tool"], entry["version"], entry["released"], entry["tier"]) == ("ghidra", "12.2", "2026-10-22", "repo")
    assert entry["signer"] == {"identity": "", "kind": "none"} and entry["signature"] == ""
    assert entry["artifacts"] == [
        {"name": GHIDRA_ZIP, "sha256": GHIDRA_SHA, "size": 569712708,
         "url": f"https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/{GHIDRA_ZIP}"},
        {"name": GRADLE_ZIP, "sha256": GRADLE_SHA, "size": 135071037,
         "url": f"https://services.gradle.org/distributions/{GRADLE_ZIP}"},
        {"name": f"{GRADLE_ZIP}.asc", "sha256": GRADLE_ASC_SHA, "size": 801,
         "url": f"https://services.gradle.org/distributions/{GRADLE_ZIP}.asc"},
        {"name": GUAVA, "sha256": GUAVA_SHA, "size": 3057659,
         "url": f"https://repo1.maven.org/maven2/com/google/guava/guava/33.7.2-jre/{GUAVA}"}]


def test_the_zips_come_only_from_checked_add_lines():
    """Turned from the first image's test, which held both zips to COPY lines from artifacts/."""
    found = stages()
    adds = [(name, line) for name, lines in found.items() for line in lines if line.startswith("ADD ")]
    assert adds == [("unpack", f"ADD --checksum=sha256:{a['sha256']} {a['url']} /tmp/{a['name']}")
                    for a in supply.read_lock("ghidra", REPO)["artifacts"]]
    assert not [line for lines in found.values() for line in lines if "artifacts/" in line]


# --- Gradle's signature ---------------------------------------------------------------------------------

def test_the_committed_key_is_gradles_current_key():
    """The file holds one key block, and its first packet is the public key whose version 4 fingerprint, the SHA-1 of
    0x99, the packet's length and its body (RFC 4880, 12.2), is the one Gradle's page names."""
    text = (FOLDER / "gradle-signing-key.asc").read_text(encoding="ascii")
    assert text.count("-----BEGIN PGP PUBLIC KEY BLOCK-----") == 1 and "PRIVATE" not in text
    body = text.split("\n\n", 1)[1].split("\n=", 1)[0]
    data = base64.b64decode(body.replace("\n", ""), validate=True)
    # An old-format packet header: tag 6, a public key, with a two-byte length.
    assert data[0] == 0x99
    length = int.from_bytes(data[1:3], "big")
    assert data[3] == 4
    assert hashlib.sha1(data[:3 + length], usedforsecurity=False).hexdigest().upper() == GRADLE_FINGERPRINT


def test_the_build_checks_gradles_signature_before_it_unpacks_gradle():
    """The check is one sealed step of the unpack stage, after the ADD lines and the key and before any step that opens
    the zip. Its shell stops at the first failure (set -e), gpgv reads the committed key alone, and the step passes only
    as supply.verify_openpgp does: no status that refuses, one good and valid signature and no other, and
    the primary key Gradle's page names. A revoked or expired key therefore stops the build."""
    unpack = stages()["unpack"]
    [copied] = [n for n, line in enumerate(unpack) if line.startswith("COPY ")]
    assert unpack[copied] == "COPY gradle-signing-key.asc /opt/knight/gradle-signing-key.asc"
    [check] = [n for n, line in enumerate(unpack) if "gpgv" in line]
    opened = [n for n, line in enumerate(unpack) if "jar xf" in line]
    added = [n for n, line in enumerate(unpack) if line.startswith("ADD ")]
    assert len(added) == 4 and max(added) < copied < check < min(opened)
    line = unpack[check]
    assert line.startswith('RUN --network=none ["/bin/sh", "-c", "set -e; ')
    assert ("; gpgv --homedir /tmp --status-fd 1 --keyring /tmp/gradle-signing-key.gpg "
            f"/tmp/{GRADLE_ZIP}.asc /tmp/{GRADLE_ZIP} > /tmp/gradle.status; ") in line
    assert line.endswith(f"; grep -Fxq '{GRADLE_VALID}' /tmp/gradle.status\"]")
    # The day and the second the signature was made, read from the signature file and from nowhere else.
    assert re.fullmatch(r"\[GNUPG:\] VALIDSIG [0-9A-F]{40} \d{4}-\d\d-\d\d \d{10} 0 4 0 1 10 00 [0-9A-F]{40}", GRADLE_VALID)
    # The statuses that refuse are Knight's own list, whole, so the build can take nothing the host check refuses.
    refused = "|".join(sorted(supply.REFUSING_STATUS))
    assert f"; if grep -Eq '^[[]GNUPG:[]] ({refused})( |$)' /tmp/gradle.status; then exit 1; fi; " in line
    assert "; for word in NEWSIG GOODSIG VALIDSIG; do test $(grep -Ec " in line and " /tmp/gradle.status) = 1; done; " in line
    # Nothing in the step may turn a failure into a pass.
    assert "||" not in line and "set +e" not in line and "2>" not in line


def test_the_fingerprint_stands_beside_the_hash_and_cites_gradles_page_and_nothing_says_it_is_skipped():
    readme = (FOLDER / "README.md").read_text(encoding="utf-8")
    [line] = [line for line in readme.splitlines() if GRADLE_SHA in line]
    assert GRADLE_FINGERPRINT in line and GRADLE_KEYS_PAGE in line
    dockerfile = (FOLDER / "Dockerfile").read_text(encoding="utf-8")
    trust = (REPO / "config" / "supply" / "trust.yaml").read_text(encoding="utf-8")
    source = (REPO / "src" / "knight" / "supply.py").read_text(encoding="utf-8")
    for text in (dockerfile, trust, source):
        assert GRADLE_FINGERPRINT in text and GRADLE_KEYS_PAGE in text
    # One Gradle everywhere: no page, comment or line of the build names another release of it.
    for name in ("containers/ghidra/Dockerfile", "containers/ghidra/README.md", "containers/ghidra/tool.lock", "config/supply/trust.yaml",
                 "src/knight/supply.py", "docs/engineering/known-gaps.md"):
        assert set(re.findall(r"[Gg]radle[- ](\d+\.\d+\.\d+)", (REPO / name).read_text(encoding="utf-8"))) == {"9.9.4"}, name
    pages = [readme, dockerfile, trust, source] + [(REPO / name).read_text(encoding="utf-8") for name in
                                                  ("docs/engineering/known-gaps.md", "README.md", "docs/tool-freshness.md")]
    for text in pages:
        plain = " ".join(text.replace("\n#", " ").replace("\n  #", " ").split())
        # known-gaps.md says so of re-identify's record, which has nothing to do with Gradle.
        plain = plain.replace("is the image's word, which Knight does not check", "")
        for skipped in ("does not check the signature Gradle", "does not check the one Gradle", "Knight does not check that signature",
                        "which Knight does not check", ".asc signature is not checked", "zip.asc; Knight does not check"):
            assert skipped not in plain, skipped


def test_the_readme_says_when_the_folder_lands_and_what_the_export_script_must_keep():
    # The folder comes with its profile, and it takes re-identify's rule for a file of several programs.
    text = " ".join((FOLDER / "README.md").read_text(encoding="utf-8").split())
    for named in ("This folder lands together with that profile, not before", "lets through only a file that starts as an ELF",
                  "`llvm-lipo`", "the knowledge base's own names first", "incomplete, never clean"):
        assert named in text, named


# --- the stages -------------------------------------------------------------------------------------------------------

def test_every_base_is_pinned_by_digest_and_each_stage_builds_from_its_own():
    found = stages()
    assert list(found) == ["wrapper", "unpack", "natives", ""]
    assert re.fullmatch(r"FROM golang:\S+@sha256:[0-9a-f]{64} AS wrapper", found["wrapper"][0])
    assert found["unpack"][0] == f"FROM {JDK} AS unpack"
    assert found["natives"][0] == f"FROM {TOOLCHAIN} AS natives"
    assert found[""][0] == f"FROM {JDK}"


def test_the_final_stage_installs_nothing_and_holds_nothing_of_the_toolchain():
    last = stages()[""]
    # Its one step takes two packages of the base away, before anything of ours comes in and before the user is set.
    assert [line for line in last if line.split(" ")[0] in ("RUN", "ADD", "CMD", "ARG")] == [PURGE], last
    assert last.index(PURGE) < min(n for n, line in enumerate(last) if line.startswith(("COPY ", "USER ")))
    copies = [line for line in last if line.startswith("COPY ")]
    assert copies == ["COPY --from=unpack /opt/ghidra /opt/ghidra",
                      "COPY --from=natives /out/ /opt/ghidra/",
                      "COPY --chmod=0555 check/KnightDecompileOne.java /opt/knight/check/KnightDecompileOne.java",
                      "COPY --chmod=0555 export/KnightAnalyzers.java export/KnightAsk.java export/KnightContents.java export/KnightExport.java export/analyzers.txt export/sinks.txt /opt/knight/export/",
                      "COPY --chmod=0555 export/entry.sh /opt/knight/export/entry.sh",
                      "COPY --from=wrapper --chmod=0555 /out/knight-wrapper /usr/local/bin/knight-wrapper"]
    assert not [line for line in last if "gradle" in line.lower()]


def test_the_natives_stage_runs_only_with_no_network_and_builds_offline_for_arm64_alone():
    natives = stages()["natives"]
    runs = [line for line in natives if line.split(" ")[0].upper() == "RUN"]
    assert len(runs) == 1 and runs[0].startswith("RUN --network=none ["), runs
    assert "ARG TARGETARCH" in natives
    amd64, _, arm64 = runs[0].partition(" arm64) ")
    # amd64 keeps the natives the release ships; arm64 builds its own, with Gradle told to stay offline.
    assert "gradle" not in amd64 and "os/linux_x86_64/decompile" in amd64
    assert "/opt/gradle/bin/gradle --offline --no-daemon buildNatives" in arm64
    for built in ("Ghidra/Features/Decompiler:decompile", "Ghidra/Features/Decompiler:sleigh",
                  "Ghidra/Features/FileFormats:lzfse", "GPL/DemanglerGnu:demangler_gnu_v2_24",
                  "GPL/DemanglerGnu:demangler_gnu_v2_41"):
        assert built in arm64, built
    assert "ghidra builds for linux/amd64 and linux/arm64 only" in arm64
    # Every other step of the file is sealed too: pin_problems reads each RUN.
    for name, lines in stages().items():
        steps = [line for line in lines if line.startswith("RUN ")]
        assert steps and all(line.startswith("RUN --network=none ") for line in steps), name


def released(tmp_path, *left_out):
    """The places of Ghidra's zip the step that takes two parts out touches, made up, but for those of `left_out`; and that step on them."""
    ghidra, module = tmp_path / "ghidra", tmp_path / "ghidra" / "Ghidra" / "Framework" / "Generic"
    held = {"Ghidra/Features/GhidraServer/data/yajsw-stable-13.18/lib/netty.jar": "n", "Ghidra/Features/GhidraServer/data/kept": "k",
            "Ghidra/Framework/Generic/lib/guava-32.1.3-jre.jar": "old", "Ghidra/Framework/Generic/lib/other.jar": "o",
            "Ghidra/Framework/Generic/Module.manifest": "MODULE FILE LICENSE: lib/guava-32.1.3-jre.jar Apache License 2.0\n"}
    for place, text in held.items():
        if place not in left_out:
            (ghidra / place).parent.mkdir(parents=True, exist_ok=True)
            (ghidra / place).write_text(text, encoding="utf-8")
    (tmp_path / "new.jar").write_text("new", encoding="utf-8")
    [step] = [line for line in stages()["unpack"] if "yajsw" in line]
    shell, flag, words = json.loads(step.removeprefix("RUN --network=none "))
    assert words.count("/opt/ghidra") == 2 and words.count(f"/tmp/{GUAVA}") == 1
    words = words.replace("/opt/ghidra", str(ghidra)).replace(f"/tmp/{GUAVA}", str(tmp_path / "new.jar"))
    return module, lambda: subprocess.run([shell, flag, words], capture_output=True, text=True, timeout=30, check=False)


def test_the_two_parts_with_published_holes_go_out_and_the_mended_library_stands_under_its_own_name(tmp_path):
    # Failed before: the scan found one critical and four high holes in Ghidra's zip that a newer release of the part mends.
    module, run = released(tmp_path)
    done = run()
    assert done.returncode == 0, done.stderr
    assert sorted(p.name for p in (module / "lib").iterdir()) == [GUAVA, "other.jar"] and (module / "lib" / GUAVA).read_text(encoding="utf-8") == "new"
    assert [p.name for p in (tmp_path / "ghidra/Ghidra/Features/GhidraServer/data").iterdir()] == ["kept"]
    # No file of upstream's is edited, as the README's line on its source says; so the README names the lists that still hold the old name.
    assert (module / "Module.manifest").read_text(encoding="utf-8").count("guava-32.1.3-jre.jar") == 1
    readme = (FOLDER / "README.md").read_text(encoding="utf-8")
    [said] = [line for line in readme.splitlines() if "no file of the release is edited" in line]
    assert all(f"`{name}`" in said for name in ("bom.json", "classpath.frag", "Module.manifest", "LICENSE.txt"))


@pytest.mark.parametrize("gone", ["Ghidra/Features/GhidraServer/data/yajsw-stable-13.18/lib/netty.jar", "Ghidra/Framework/Generic/lib/guava-32.1.3-jre.jar"])
def test_a_release_packed_otherwise_stops_the_build(tmp_path, gone):
    _, run = released(tmp_path, gone)
    assert run().returncode != 0


def test_a_second_guava_anywhere_in_the_release_stops_the_build(tmp_path):
    module, run = released(tmp_path)
    (module.parent / "guava-34.0.0-jre.jar").write_text("newer", encoding="utf-8")
    assert run().returncode != 0


def test_ghidra_is_wrapped_and_its_entrypoint_stays_the_tool():
    """The wrapper hands Ghidra its binary on standard input, so the folder is on WRAPPED
    and its last stage carries the wrapper, while the image's entrypoint stays Ghidra's own headless launcher."""
    assert "ghidra" in images.WRAPPED
    last = stages()[""]
    assert "COPY --from=wrapper --chmod=0555 /out/knight-wrapper /usr/local/bin/knight-wrapper" in last
    assert [line for line in last if line.startswith("ENTRYPOINT")] == ['ENTRYPOINT ["/opt/ghidra/support/analyzeHeadless"]']
    assert [line for line in last if line.startswith("USER")] == ["USER 65534:65534"]
    # stage_wrapper refuses a wrapped folder that holds a wrapper tree of its own.
    assert not (FOLDER / "wrapper").exists()


# --- the folder's other files -----------------------------------------------------------------------------------------

def test_the_folder_holds_twelve_files_and_no_python():
    held = sorted(p.relative_to(FOLDER).as_posix() for p in FOLDER.rglob("*") if p.is_file())
    assert held == ["Dockerfile", "README.md", "check/KnightDecompileOne.java", "export/KnightAnalyzers.java", "export/KnightAsk.java", "export/KnightContents.java",
                    "export/KnightExport.java",
                    "export/analyzers.txt", "export/entry.sh", "export/sinks.txt", "gradle-signing-key.asc", "tool.lock"]


def test_the_decompile_check_prints_two_counts_and_nothing_of_the_binary():
    source = (FOLDER / "check" / "KnightDecompileOne.java").read_text(encoding="utf-8")
    assert len(source.splitlines()) <= 60
    # GhidraScript's own print helpers and a stack trace would each write text the binary chose.
    assert re.findall(r"\bprint\w*\s*\(", source) == ["println("] and source.count(COUNTS) == 1
    assert not re.search(r"getName|getEntryPoint|getC\(|getErrorMessage|System\.err|Msg\.", source)


def test_the_readme_gives_each_pinned_hash_its_second_source():
    lines = (FOLDER / "README.md").read_text(encoding="utf-8").splitlines()
    for artifact in supply.read_lock("ghidra", REPO)["artifacts"]:
        [line] = [line for line in lines if artifact["sha256"] in line]
        assert artifact["name"] in line and "second source" in line, line


# --- the export -----------------------------------------------------------------------------------------

EXPORT = FOLDER / "export"
# What entry.sh hands Ghidra, in the order it stands: the project's folder and name, the file, the three scripts, the work
# folder and the hash the last script gets, and the options.
HANDED = ["{work}/project", "call", "-import", "{work}/artifact", "-scriptPath", "{scripts}", "-preScript", "KnightAnalyzers.java", "{work}", "functions",
          "-postScript", "KnightAsk.java", "{work}", "-postScript", "KnightExport.java", "{work}", "{sha}", "functions", "-analysisTimeoutPerFile", "900", "-deleteProject", "-max-cpu", "1", "-log", "{work}/ghidra.log"]
SMALL = (REPO / "tests" / "fixtures" / "ghidra" / "small.jsonl").read_bytes()


def entry(tmp_path: Path, data: bytes, does: str = "", *args: str, action: str | None = "functions", **caps: int) -> subprocess.CompletedProcess[bytes]:
    """entry.sh as it stands, but for the launcher it starts, which is a stand-in whose body is `does` with $W the work
    folder, and any cap of `caps`. Its work folder goes under tmp_path."""
    fake = tmp_path / "headless"
    fake.write_text(f'#!/bin/bash\nprintf "%s\\n" "$@" > {tmp_path}/handed\nW=$9\necho LOG-LINE\n{does}\n', encoding="utf-8")
    fake.chmod(0o755)
    text = (EXPORT / "entry.sh").read_text(encoding="utf-8")
    swaps = {"HEADLESS=/opt/ghidra/support/analyzeHeadless": f"HEADLESS={fake}", "/tmp/knight-ghidra.XXXXXXXX": f"{tmp_path}/work.XXXXXXXX"}
    swaps |= {next(line for line in text.splitlines() if line.startswith(f"{name}=")): f"{name}={cap}" for name, cap in caps.items()}
    for old, new in swaps.items():
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    script = tmp_path / "entry.sh"
    script.write_text(text, encoding="utf-8")
    return subprocess.run(["/bin/bash", str(script), *([action] if action is not None else []), *args], input=data, capture_output=True, timeout=60, check=False)


WRITES = f"cat {REPO}/tests/fixtures/ghidra/small.jsonl > $W/export.jsonl"


def test_the_export_entry_prints_the_export_and_nothing_else_and_keeps_ghidras_log_off_standard_output(tmp_path):
    # Ghidra 12.2 writes its log to standard output (log4j-appender-console.xml, SYSTEM_OUT), so left alone it would stand
    # in front of the export and the parser would refuse every one.
    data = b"\x7fELF" + b"a" * 60
    ran = entry(tmp_path, data, WRITES)
    assert (ran.returncode, ran.stdout) == (0, SMALL) and b"LOG-LINE" in ran.stderr
    [work] = tmp_path.glob("work.*")
    assert (work / "artifact").read_bytes() == data and work.stat().st_mode & 0o077 == 0
    named = {"work": work, "scripts": "/opt/knight/export", "sha": hashlib.sha256(data).hexdigest()}
    assert (tmp_path / "handed").read_text(encoding="utf-8").splitlines() == [word.format(**named) for word in HANDED]


def test_ghidras_cache_settings_and_short_lived_files_go_in_the_calls_own_folder(tmp_path):
    # Without the first Ghidra 12.2 writes under /var/tmp (ApplicationUtilities.java), and a call's root is read only.
    ran = entry(tmp_path, b"\x7fELF", f'printf "%s\\n" "$XDG_CACHE_HOME" "$HOME" "$JAVA_TOOL_OPTIONS" > {tmp_path}/said; '
                                      f'test -d "$XDG_CACHE_HOME" -a -d "$HOME" -a -d "$W/temp" || exit 1; {WRITES}')
    [work] = tmp_path.glob("work.*")
    assert ran.returncode == 0, ran.stderr
    assert (tmp_path / "said").read_text().splitlines() == [f"{work}/cache", f"{work}/home",
                                                            f"-Duser.home={work}/home -Djava.io.tmpdir={work}/temp -XX:-UsePerfData"]


def test_the_export_entry_takes_no_path_argument(tmp_path):
    for args in (["/etc/passwd"], ["-import", "/etc/passwd"], [""]):
        ran = entry(tmp_path, b"\x7fELF", WRITES, *args)
        assert (ran.returncode, ran.stdout) == (3, b"") and not (tmp_path / "handed").exists(), args


SAID = {6: "llvm-lipo", 7: "holds other programs inside it", 9: "", 11: "reversed byte order"}


@pytest.mark.parametrize("case", program_cases.CASES, ids=[case.name for case in program_cases.CASES])
def test_the_entry_answers_each_file_of_the_one_table_as_the_table_says(tmp_path, case):
    # An older kernel with its drivers inside, or a collection with its kind changed, came out as one.
    ran = entry(tmp_path, case.data, WRITES)
    assert (ran.returncode, ran.stdout) == (case.ghidra, b"" if case.ghidra else SMALL), ran.stderr
    assert (tmp_path / "handed").exists() == (case.ghidra == 0)
    if case.ghidra:
        assert ran.stderr.count(b"\n") == 1 and SAID[case.ghidra].encode() in ran.stderr


@pytest.mark.parametrize(("data", "code", "said"), [
    (b"", 4, "no binary arrived"),
    (b"a" * 101, 16, "larger than 100 bytes"),
    # What the one table leaves to each tool: a table cut in its count or its entry, and Windows letters said to lie past the end.
    (b"\xca\xfe\xba\xbe\x00", 9, "a kind this export does not describe"),
    (program_cases.table(program_cases.PLAIN)[:20], 9, "do not agree"),
    (program_cases.table(program_cases.PLAIN, wide=True)[:39], 9, "do not agree"),
    (b"MZ".ljust(60, b"\0") + b"\xff" * 4, 9, "a kind this export does not describe"),
    # Stricter than the rule: Ghidra follows a command of an odd length, and no linker writes one.
    (program_cases.mac(struct.pack("<II", 0x32, 10) + bytes(4)), 9, "do not agree"),
], ids=["empty", "too-large", "cut-count", "cut-entry", "cut-entry-64", "letters-past-the-end", "odd-length"])
def test_a_file_the_entry_does_not_take_exits_nonzero_with_no_export_before_ghidra_starts(tmp_path, data, code, said):
    ran = entry(tmp_path, data, WRITES, MAX_INPUT=100)
    assert (ran.returncode, ran.stdout) == (code, b"") and said.encode() in ran.stderr and ran.stderr.count(b"\n") == 1
    assert not (tmp_path / "handed").exists()


def test_the_commands_are_read_once_and_a_file_of_too_many_is_refused(tmp_path):
    # A started program for each command would let one file hold the call up. The rule's two limits, each shown
    # by a file just past it that is sound but for that, beside the same file just inside.
    command = struct.pack("<II", 0x32, 8)
    for n, (count, caps, code) in enumerate(((40, {}, 0), (40, {"MAX_COMMANDS": 39}, 9), (40, {"MAX_AREA": 319}, 9), (40, {"MAX_AREA": 320, "MAX_COMMANDS": 40}, 0))):
        (tmp_path / str(n)).mkdir()
        assert entry(tmp_path / str(n), program_cases.mac(*[command] * count), WRITES, **caps).returncode == code, n
    source = (EXPORT / "entry.sh").read_text(encoding="utf-8")
    assert f"MAX_AREA={program_cases.MAX_AREA}\nMAX_COMMANDS={program_cases.MAX_COMMANDS}\n" in source
    assert source[source.index("  for ((k"):source.index("  done\n")].count("words") == 0


@pytest.mark.parametrize(("does", "code", "said"), [
    ("exit 0", 2, "Ghidra did not import or analyse the file"),
    ("echo REPORT: Import failed; exit 0", 2, "Ghidra did not import or analyse the file"),
    (f"{WRITES.replace('export.jsonl', 'export.part')}; exit 0", 2, "Ghidra did not import or analyse the file"),
    (f"{WRITES}; exit 1", 2, "Ghidra ended with a failure"),
    (f"{WRITES}; kill -9 $$", 2, "Ghidra ended with a failure"),
    (f"{WRITES}; : > $W/deadline", 5, "past its 900 second deadline"),
    (f"{WRITES}; : > $W/several", 6, "more than one program"),
    (f"{WRITES}; : > $W/kind", 9, "a kind this export does not describe"),
    (f"{WRITES}; echo more >> $W/export.jsonl", 10, "the export passed its"),
], ids=["silent", "import-failed", "cut-short", "failed", "killed", "deadline", "several", "kind", "too-large"])
def test_ghidras_own_exit_is_not_trusted_and_a_run_that_left_no_whole_export_prints_none(tmp_path, does, code, said):
    # AnalyzeHeadless 12.2 exits 0 when an import or a script fails, so a zero exit alone would pass an empty call as done.
    ran = entry(tmp_path, b"\x7fELF", does, MAX_EXPORT=len(SMALL))
    assert (ran.returncode, ran.stdout) == (code, b"") and said.encode() in ran.stderr.splitlines()[-1]


def test_an_export_of_no_function_is_refused_and_one_of_one_function_is_not(tmp_path):
    # A header and a trailer are a sound form, so a file Ghidra saw nothing in read as one with no place in it.
    lines = SMALL.splitlines(keepends=True)
    for n, (kept, code) in enumerate((([lines[0], lines[-1]], 17), ([lines[0], lines[1], lines[-1]], 0))):
        (tmp_path / str(n)).mkdir()
        (tmp_path / f"{n}.jsonl").write_bytes(b"".join(kept))
        ran = entry(tmp_path / str(n), b"\x7fELF", f"cat {tmp_path}/{n}.jsonl > $W/export.jsonl")
        assert (ran.returncode, ran.stdout) == (code, b"" if code else b"".join(kept)), ran.stderr


def test_a_log_a_binary_fills_is_cut_and_the_export_still_comes(tmp_path):
    ran = entry(tmp_path, b"\x7fELF", f"head -c 3000000 /dev/zero | tr '\\0' a; {WRITES}")
    assert (ran.returncode, ran.stdout) == (0, SMALL) and len(ran.stderr) == 1048576


def test_the_readme_names_every_exit_code_of_the_entry():
    source = (EXPORT / "entry.sh").read_text(encoding="utf-8")
    codes = {int(code) for code in re.findall(r"refuse (\d+) \"", source)}
    readme = (FOLDER / "README.md").read_text(encoding="utf-8")
    assert codes == {int(code) for code in re.findall(r"^\| (\d+) \| ", readme, re.M)} == {2, 3, 4, 5, 6, 7, 9, 10, 11, 16, 17, 18}
    # Knight has words for each and for no other, none of them calls a file clean, and a number re-identify uses too says the
    # same thing there.
    assert set(parse.GHIDRA_ENDINGS) == codes and not any("clean" in words for words in parse.GHIDRA_ENDINGS.values())
    assert [parse.ghidra_ending(code) for code in (0, 1, 8, 137, None, "6", True)] == [None] * 7
    shared = {code: (parse.GHIDRA_ENDINGS[code], parse.IDENTIFY_ENDINGS[code]) for code in codes & set(parse.IDENTIFY_ENDINGS)}
    # 3 is a wrong start in each, though re-identify takes no word at all and this entry one of two.
    assert set(shared) == {2, 3, 4, 5, 7, 9, 10, 11} and all("was started with" in words for words in shared[3]) and shared[11][0] == shared[11][1]


def test_the_scripts_limits_are_the_parsers():
    source = (EXPORT / "KnightExport.java").read_text(encoding="utf-8")
    held = {name: int(value.replace("_", "")) for name, value in re.findall(r"static final int (MAX_\w+) = ([\d_]+);", source)}
    assert held == {"MAX_FUNCTIONS": parse.GHIDRA_MAX_FUNCTIONS, "MAX_IMPORTS": parse.GHIDRA_MAX_IMPORTS, "MAX_CALLERS": parse.GHIDRA_MAX_CALLERS,
                    "MAX_TOTAL_CALLERS": parse.GHIDRA_MAX_TOTAL_CALLERS, "MAX_TOTAL_IMPORTS": parse.GHIDRA_MAX_TOTAL_IMPORTS}
    assert f'FORMAT = "{parse.GHIDRA_FORMAT}"' in source and f'compile("{parse.GHIDRA_IMPORT_NAME.pattern}")' in source
    assert parse.GHIDRA_COUNT_LIMIT == parse.GHIDRA_SIZE_LIMIT == 0xFFFFFFFF + 1 and "MAX_COUNT = 0xFFFFFFFFL;" in source
    languages = re.search(r"LANGUAGES = Set\.of\(([^;]*)\);", source)
    assert languages is not None and re.findall(r'"([^"]+)"', languages[1]) == list(parse.GHIDRA_LANGUAGES)
    shell = (EXPORT / "entry.sh").read_text(encoding="utf-8")
    assert f"MAX_EXPORT={parse.MAX_INPUT}\n" in shell and "MAX_INPUT=67108864\n" in shell


def test_the_script_takes_the_three_kinds_the_entry_lets_through_and_no_other():
    # Ghidra names a crash dump a Windows program too (Minidump.java), so the entry's own look at the first bytes stands first.
    source = (EXPORT / "KnightExport.java").read_text(encoding="utf-8")
    assert 'KINDS = Map.of("Executable and Linking Format (ELF)", "elf", "Portable Executable (PE)", "pe", MACHO, "macho");' in source
    assert "|| !KINDS.containsKey(currentProgram.getExecutableFormat())) {" in source and set(parse.GHIDRA_LOADERS) == {"elf", "pe", "macho"}
    # The second lock on a program that carries others: the two questions Ghidra's own loader asks, before anything is gathered.
    asked = source.index("if (MACHO.equals(currentProgram.getExecutableFormat()) && carriesOthers()) {")
    assert asked < source.index("        gather();") and 'resolve("several")' in source[asked:asked + 180]
    assert "if (MachoPrelinkUtils.isMachoPrelink(provider, monitor) || MachoPrelinkUtils.isMachoFileset(provider)) {" in source


# The tests on the three scripts read their text: they are green for a script that does not compile. What compiles them is
# the image's build, whose first check starts all three.


def test_the_script_writes_the_headers_keys_in_order_and_says_finished_only_past_its_look_at_the_clock():
    # The word is written in one place, and a run whose time ran out returns before it.
    source = (EXPORT / "KnightExport.java").read_text(encoding="utf-8")
    header = source[source.index('line("{\\"analysis'):source.index("int dropped = body(sinks);")]
    assert tuple(re.findall(r'\\"([a-z_0-9]+)\\":', header)) == parse.GHIDRA_HEADER_KEYS
    late = source.index("if (analysisTimeoutOccurred()) {")
    said = '(clean && answered && !arm && left == 0 && !cutShort ? "finished" : "in_part")'
    assert source.count('"finished"') == 1 and late < source.index("return;", late) < source.index(said) and set(parse.GHIDRA_ANALYSIS) == {"finished", "in_part"}


def test_an_analyzer_that_crashes_takes_the_mark_away_and_the_export_says_in_part():
    # Ghidra logs a crashed analyzer, goes on and calls the analysis a success.
    before = (EXPORT / "KnightAnalyzers.java").read_text(encoding="utf-8")
    listening = before[before.index("class Listening extends Log4jErrorLogger {"):before.index("    @Override\n    public void run() throws Exception {")]
    # Both ways an error is logged take the mark away, and pass the message on to Ghidra's own logger.
    assert listening.count("public void error(Object originator, Object message") == listening.count("            heard();\n            super.error(originator, message") == 2
    assert listening.count("Files.deleteIfExists(clean);") == 1 and "throw new UncheckedIOException(e);" in listening
    # The mark is laid before the listening starts, the import's log is read behind it, and a second program says so before either is laid again.
    order = ['resolve("prepared"))) {', 'Files.createFile(work.resolve("several"));', 'Files.createFile(work.resolve("clean"));',
             'Msg.setErrorLogger(new Listening(work.resolve("clean")));', 'Files.writeString(work.resolve("prepared"), Long.toString(imported(work)));']
    assert [before.count(step) for step in order] == [1] * 5 and [before.index(step) for step in order] == sorted(before.index(step) for step in order)
    after = (EXPORT / "KnightExport.java").read_text(encoding="utf-8")
    # The script that sets the analyzers ran, or there is no export: the header says that Function ID was off.
    unset = after.index('if (!Files.exists(work.resolve("prepared"))) {')
    assert unset < after.index("throw new IllegalStateException(", unset) < after.index('boolean clean = Files.exists(work.resolve("clean"));') < after.index("        gather();")


def test_a_function_the_decompiler_gave_no_answer_for_makes_the_export_say_in_part():
    # Ghidra 12.2 says nothing when its decompiler crashes or runs out of time inside the step that finds
    # where a switch goes (DecompilerSwitchAnalysisCmd.analyzeFunction returns), so the listener hears nothing and the export
    # said finished. Failed before: there was no KnightAsk.java.
    ask = (EXPORT / "KnightAsk.java").read_text(encoding="utf-8")
    # Asked as the step asks, and of every jump whose target is worked out in the run.
    assert ask.count("new SwitchAnalysisDecompileConfigurer(currentProgram).configure(decompiler);") == 1
    # The constant analyzer writes down one guessed target or several after a decompiler that died, so no
    # count of them may spare a jump the question, and the kind is the processor's own, before an analyzer calls the jump a call.
    kind = "FlowType flow = instruction.getPrototype().getFlowType(instruction.getInstructionContext());\n                if (!flow.isJump() || !flow.isComputed()) {\n                    continue;"
    assert ask.count(kind) == 1 and "followed" not in ask and "instruction.getFlowType()" not in ask and "getReferenceType" not in ask
    # And each target an answer names is held to the jump's own, the default case left out as Ghidra's step leaves it out.
    lost = ask[ask.index("private boolean lost("):ask.index("private boolean answered()")]
    assert "if (!byDefault && !held.contains(cases[n])) {\n                    return true;" in lost
    assert "DEFAULT_CASE = 0xbad1abe1;" in ask and "n == values.length || n < values.length && values[n] == DEFAULT_CASE" in lost
    # Four ways to be left without an answer, each of them false: no decompiler, no time, a crash or a time limit, and targets the step lost.
    answered = ask[ask.index("private boolean answered() throws Exception {"):ask.index("    @Override\n    public void run() throws Exception {")]
    for wrong in ("if (!decompiler.openProgram(currentProgram)) {", "if (System.nanoTime() - began > LOOK_SECONDS * 1_000_000_000L) {",
                  "if (!answer.decompileCompleted() || lost(function, answer)) {"):
        assert re.search(re.escape(wrong) + r"\n +return false;", answered), wrong
    # The clock is asked before the search for the function around a jump, which takes time too (the same read).
    assert answered.index("System.nanoTime() - began") < answered.index("UndefinedFunction.findFunctionUsingSimpleBlockModel(")
    assert answered.count("return false;") == 3 and answered.count("return true;") == 1 and "decompiler.dispose();" in answered
    # The mark is made in one place, behind that answer alone, and a script that failed made none.
    run = ask[ask.index("    @Override\n    public void run() throws Exception {"):]
    assert ask.count("Files.") == 1 and 'if (answered()) {\n                Files.createFile(Path.of(getScriptArgs()[0]).resolve("asked"));' in run
    # Headless Ghidra runs no further script once one has thrown (HeadlessAnalyzer.runScriptsList), so this one throws nothing on.
    assert "catch (CancelledException e) {\n            throw e;" in run and "catch (Throwable e) {" in run and "catch (Exception" not in run and run.count("throw ") == 1
    # Its whole look fits in what the entry keeps beside the analysis, with time left for the import and the export.
    seconds = [int(re.search(rf"{name} = (\d+);", ask)[1]) for name in ("ASK_SECONDS", "LOOK_SECONDS")]
    entry_text = (EXPORT / "entry.sh").read_text(encoding="utf-8")
    call, analysis = (int(re.search(rf"^{name}=(\d+)$", entry_text, re.MULTILINE)[1]) for name in ("CALL_SECONDS", "ANALYSIS_SECONDS"))
    assert sum(seconds) <= 90 <= (call - analysis) / 2
    # It prints nothing and reads no name, no text and no message of the decompiler.
    code = re.sub(r"//.*|/\*.*?\*/", "", ask)
    assert not re.search(r"getName|getC\(|getDecompiledFunction|getErrorMessage|getLabel(?!Values\(\))|getSymbol|System\.(out|err)|print|Msg\.", code)
    export = (EXPORT / "KnightExport.java").read_text(encoding="utf-8")
    assert export.count('boolean answered = Files.exists(work.resolve("asked"));') == 1 and "&& answered &&" in export


def test_every_export_of_a_32_bit_arm_program_says_in_part():
    # Ghidra issue 10200. In a stripped Thumb program 12.2 finds far fewer functions than there are, and gives no
    # sign of it. The fault hides the Thumb code itself, so what was found cannot say whether there is any: the processor decides.
    export = (EXPORT / "KnightExport.java").read_text(encoding="utf-8")
    assert export.count('boolean arm = language.startsWith("ARM:");') == 1 and "&& !arm &&" in export
    assert [language for language in parse.GHIDRA_LANGUAGES if language.startswith("ARM:")] == ["ARM:LE:32:v8"]
    # Knight's own parser takes no other word for such a program.
    [header, *rest] = [json.loads(line) for line in SMALL.splitlines()[:-1]]
    for word, taken in (("finished", False), ("in_part", True)):
        body = b"".join(json.dumps(line, sort_keys=True, separators=(",", ":")).encode() + b"\n" for line in ({**header, "language": "ARM:LE:32:v8", "analysis": word}, *rest))
        end = {"functions_dropped": 0, "lines": 1 + len(rest), "sha256": hashlib.sha256(body).hexdigest(), "trailer": "end"}
        data = body + json.dumps(end, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        if taken:
            assert parse.ghidra_json_v1(data)[0]["analysis"] == word
        else:
            with pytest.raises(parse.ParseError, match="an export of a 32 bit ARM program says finished"):
                parse.ghidra_json_v1(data)
    # It stands for this release alone.
    assert supply.read_lock("ghidra", REPO)["version"] == "12.2"
    readme = " ".join((FOLDER / "README.md").read_text(encoding="utf-8").split())
    for named in ("A program for a 32 bit ARM processor is always `in_part`", "issue 10200", "`KnightAsk.java` asks the decompiler once more"):
        assert named in readme, named


LOG = """2026-12-25 01:54:06 INFO  (ProgramLoader) Using Loader: Executable and Linking Format (ELF)
2026-12-25 01:54:08 INFO  (ProgramLoader) Additional info:"""


def test_an_error_at_the_import_takes_the_mark_away_and_what_an_honest_file_has_too_is_counted():
    # The import is over before any script can listen, and bytes Ghidra could not read as an
    # instruction are a mark in its listing and no error in its log.
    before = (EXPORT / "KnightAnalyzers.java").read_text(encoding="utf-8")
    imported = before[before.index("private static long imported(Path work)"):before.index("    @Override\n    public void run() throws Exception {")]
    assert imported.index("failed |= ERROR.matcher(line).lookingAt();") < imported.index("if (failed) {") < imported.index('Files.deleteIfExists(work.resolve("clean"));')
    # The two lines it looks for are the ones Ghidra 12.2 wrote, as LOG holds them, and nothing ends the count of lines.
    for words in re.findall(r'line\.contains\("([^"]+)"\)', imported):
        assert words in LOG, words
    assert imported.count("line.contains(") == 2 and "break" not in imported and "began = false" not in imported
    [error] = re.findall(r'Pattern ERROR = Pattern\.compile\("([^"]+)"\);', before)
    assert re.match(error, "2026-12-25 01:54:08 ERROR (ElfProgramBuilder) x") and not any(re.match(error, line) for line in LOG.splitlines())
    after = (EXPORT / "KnightExport.java").read_text(encoding="utf-8")
    assert "getBookmarkManager().getBookmarkCount(BookmarkType.ERROR)" in after and 'long importLines = Long.parseLong(Files.readString(work.resolve("prepared")));' in after
    # Neither count turns the word: an honest file can have both, and nobody has measured how many.
    word = after[after.index('line("{\\"analysis'):after.index('"in_part")')]
    assert "importLines" not in word and "getBookmark" not in word


def test_an_analyzer_with_a_dot_in_its_name_is_turned_off_like_any_other():
    # The same read, F3. A dotted name is a setting only when what stands before a dot is a switch itself.
    source = (EXPORT / "KnightAnalyzers.java").read_text(encoding="utf-8")
    assert "if (setting(name, names) || options.getType(name) != OptionType.BOOLEAN_TYPE) {" in source and 'name.contains(".")' not in source
    assert "if (names.contains(name.substring(0, dot))) {" in source


def test_an_import_that_never_ends_is_stopped_before_the_calls_own_time_and_the_call_says_so(tmp_path):
    # Ghidra's own limit holds the analysis alone.
    ran = entry(tmp_path, b"\x7fELF" + b"a" * 60, "exec sleep 40", CALL_SECONDS=2)
    assert (ran.returncode, ran.stdout) == (5, b"") and b"past its 2 second deadline" in ran.stderr
    text = (EXPORT / "entry.sh").read_text(encoding="utf-8")
    analysis, call = (int(re.search(rf"(?m)^{name}=([0-9]+)$", text)[1]) for name in ("ANALYSIS_SECONDS", "CALL_SECONDS"))
    whole = re.search(r"(?m)^timeout_seconds: ([0-9]+)$", (REPO / "profiles" / "re" / "ghidra.export.yaml").read_text(encoding="utf-8"))
    assert analysis < call < int(whole[1])


def test_what_ghidra_laid_out_nowhere_is_in_both_numbers_and_a_number_too_large_is_no_export():
    # A segment the loader could not place was in neither number, and a capped one read as exact.
    source = (EXPORT / "KnightExport.java").read_text(encoding="utf-8")
    assert "long codeBytes = code.getNumAddresses() + left;" in source and "long unread = codeBytes - code.intersect(covered()).getNumAddresses();" in source
    large = source.index("if (codeBytes > MAX_COUNT) {")
    assert source.index('Files.createFile(work.resolve("kind"));', large) < source.index("return;", large) < source.index('line("{\\"analysis')
    # A Mac program's section is code by its segment, whatever its name, and an object file or a Windows file
    # mapped whole is held to what the loader does with it.
    laid = source[source.index("private AddressSetView runnable()"):source.index("private AddressSet covered()")]
    # The file's tables are read once and not for every block.
    assert laid.count("inside()") == 1 and laid.index("List<long[]> parts = inside();") < laid.index("for (") and "Math.min(number(head + 24 + 56, 4)," in source
    assert "getExecuteSet()" in laid and "for (long[] part : parts) {" in laid and "code.add(source.getMinAddress().add(first - from), source.getMinAddress().add(last - from));" in laid
    assert "cutShort |= number(wide ? 56 : 44, 2) == 0;" in source and "if (number(head + 24 + 32, 4) < 4096) {" in source and "cutShort |= !whole;" in source
    # The places in each header, held to the layouts re-identify and the one table (tests/program_cases.py) read them by.
    elf, rest = source[source.index('loader.equals("elf")'):].split('loader.equals("pe")', 1)
    for wide, narrow, size in (("32", "28", "8 : 4"), ("54", "42", None), ("56", "44", None), ("4", "24", None), ("8", "4", "8 : 4"), ("32", "16", "8 : 4")):
        assert f"wide ? {wide} : {narrow}" in elf and (size is None or f"wide ? {size}" in elf), (wide, narrow)
    mac = rest[rest.index("0xFEEDFACFL"):]
    for pair in ("32 : 28", "0x19 : 0x1", "60 : 44", "40 : 32", "48 : 36"):
        assert f"wide ? {pair}" in mac, pair
    assert all(place in rest for place in ("head + 24 + number(head + 20, 2)", "head + 6, 2", "at += 40", "at + 36, 4) & 0x20000000L", "at + 8, 4", "at + 16, 4", "at + 20, 4"))


def test_the_known_names_are_the_knowledge_bases_and_fit_one_function_line():
    names = (EXPORT / "sinks.txt").read_text(encoding="ascii").splitlines()
    assert names == list(kb.by_sink(kb.load())) and len(names) <= parse.GHIDRA_MAX_IMPORTS


def test_the_export_script_reads_no_name_but_an_imports_and_has_one_writer():
    source = (EXPORT / "KnightExport.java").read_text(encoding="utf-8")
    code = re.sub(r"//.*|/\*.*?\*/", "", source)
    assert re.findall(r"\w+\.getName\(\)", code) == ["target.getName()"]
    assert "if (target.isExternal()) {\n                        name(made, target.getName());" in source
    for word in ("getComment", "getLabel", "getSymbol", "getSignature", "getDefinedData", "getExecutablePath", "getDomainFile", "Decomp",
                 "println(", "printf(", "Msg.", "new Date", "Instant", "currentTimeMillis"):
        assert word not in code.replace("System.err.println(", ""), word
    assert code.count("System.err.println(") == 1 and "functions=%d dropped=%d" in code
    assert code.count("out.writeBytes(") == 1 and code.count("Files.write(") == 1 and code.count("ATOMIC_MOVE") == 1
    assert "System.out" not in code + (EXPORT / "KnightAnalyzers.java").read_text(encoding="utf-8")


def test_each_analyzer_is_on_or_off_by_name_and_what_gives_names_runs_for_the_contents_alone():
    lines = [line for line in (EXPORT / "analyzers.txt").read_text(encoding="ascii").splitlines() if not line.startswith("#")]
    rows = [line.split(" ", 1) for line in lines]
    assert {word for word, _name in rows} == {"on", "off", "contents"} and len({name for _word, name in rows}) == len(rows)
    assert [name for _word, name in rows] == sorted(name for _word, name in rows)
    words = {name: word for word, name in rows}
    for name in ("Function ID", "DWARF", "Demangler GNU", "Demangler Microsoft", "Demangler Rust"):
        assert words[name] == "contents", name
    for name in ("PDB Universal", "PDB MSDIA", "Demangler Swift", "Decompiler Parameter ID", "Aggressive Instruction Finder"):
        assert words[name] == "off", name
    # The word is the action's own, and an analyzer with any other word stays off.
    source = (EXPORT / "KnightAnalyzers.java").read_text(encoding="utf-8")
    assert 'if (word.equals("on") || word.equals(getScriptArgs()[1])) {' in source


ELF = b"\x7fELF"
BOTH = WRITES + f"; sed -n '/^.\"contents\"/,$p' {REPO}/tests/fixtures/ghidra/contents.jsonl > $W/contents.jsonl"


def test_the_action_contents_runs_one_more_script_and_prints_its_part_behind_the_export(tmp_path):
    done = entry(tmp_path, ELF, BOTH, action="contents")
    behind = done.stdout.removeprefix(SMALL)
    assert (done.returncode, done.stdout[:len(SMALL)]) == (0, SMALL) and behind.startswith(b'{"contents":"knight-ghidra-contents/1"}\n') and behind.endswith(b"}\n")
    handed = (tmp_path / "handed").read_text(encoding="utf-8").splitlines()
    at = handed.index("KnightContents.java")
    assert handed[at - 1] == "-postScript" and handed.index("KnightExport.java") < at < handed.index("-analysisTimeoutPerFile")
    # Every script is told the action, and the last one when to stop: early enough to be written out before the call's own time is up.
    assert handed[handed.index("KnightAnalyzers.java") + 2] == handed[handed.index("KnightExport.java") + 3] == "contents"
    assert 900 < int(handed[at + 2]) - time.time() < 1140 - 90 + 1


def test_the_action_functions_never_starts_the_second_script(tmp_path):
    done = entry(tmp_path, ELF, BOTH)
    assert (done.returncode, done.stdout) == (0, SMALL) and "KnightContents.java" not in (tmp_path / "handed").read_text(encoding="utf-8")


def test_contents_that_did_not_come_or_passed_their_cap_give_nothing_at_all(tmp_path):
    done = entry(tmp_path, ELF, WRITES, action="contents")
    assert (done.returncode, done.stdout) == (18, b"") and b"could not be written out" in done.stderr
    done = entry(tmp_path, ELF, BOTH, action="contents", MAX_CONTENTS=100)
    assert (done.returncode, done.stdout) == (10, b"")


@pytest.mark.parametrize("given", [(None,), ("",), ("export",), ("contents", "more"), ("/etc/passwd",), ("functions contents",)])
def test_the_entry_takes_one_word_of_its_own_and_no_other(tmp_path, given):
    done = entry(tmp_path, ELF, BOTH, *given[1:], action=given[0])
    assert (done.returncode, done.stdout) == (3, b"") and not (tmp_path / "handed").exists()


def test_the_second_scripts_words_and_rooms_are_the_parsers_and_the_entrys():
    source = (EXPORT / "KnightContents.java").read_text(encoding="utf-8")
    assert f'FORMAT = "{parse.GHIDRA_CONTENTS}";' in source
    kinds = re.search(r"KINDS = \{([^}]*)\};", source)
    rooms = re.search(r"ROOM = \{([^}]*)\};", source)
    assert kinds is not None and rooms is not None and re.findall(r'"([a-z]+)"', kinds[1]) == list(parse.GHIDRA_CONTENTS_KINDS)
    each = [int(n) << 20 for n in re.findall(r"(\d+)L << 20", rooms[1])]
    shell = (EXPORT / "entry.sh").read_text(encoding="utf-8")
    assert len(each) == len(parse.GHIDRA_CONTENTS_KINDS) and sum(each) + (1 << 20) <= parse.GHIDRA_MAX_CONTENTS and f"MAX_CONTENTS={parse.GHIDRA_MAX_CONTENTS}\n" in shell
    # The longest line: a function's code, every character of it escaped to six, with its name and its signature.
    held = {name: value for name, value in re.findall(r"static final int (MAX_\w+) = ([\d_* ]+);", source)}
    code, text, name = (math.prod(int(part) for part in held[key].split("*")) for key in ("MAX_CODE", "MAX_TEXT", "MAX_NAME"))
    assert 6 * (code + text + name) + 1024 < parse.GHIDRA_MAX_CONTENTS_LINE


def test_the_second_script_writes_each_text_of_the_program_escaped_and_cut():
    source = (EXPORT / "KnightContents.java").read_text(encoding="utf-8")
    code = re.sub(r"//.*|/\*.*?\*/", "", source)
    # Whatever the program names or says goes through the one place that escapes and cuts it.
    for said in re.findall(r"\w+\.(?:getName|getFieldName|getPrototypeString|getSignature|getC|getValue)\([^)]*\)", code):
        held = code.index(said)
        line = code[code.rindex("\n", 0, held):code.index("\n", held)]
        assert "quoted(" in line or "text(" in line or "instanceof String held" in line or "getFieldName" in line or '{\\"value\\":' in line, line
    assert "c < 0x20 || c > 0x7e || c == '\"' || c == '\\\\'" in code and code.count("System.err.println(") == 1 and "System.out" not in code
    assert code.count("ATOMIC_MOVE") == 1 and "contents.part" in code


def test_the_second_script_writes_the_calls_of_a_function_in_the_order_of_their_places():
    # Failed before, seen in the image: eight runs over one file gave eight different outputs, since Ghidra hands the called functions over as a
    # set. tests/live/test_m7_exit.py runs the call twice over one file and holds the two to the same bytes. A list or a sorted map is the only thing written out.
    code = (EXPORT / "KnightContents.java").read_text(encoding="utf-8")
    calls = code[code.index("private void calls()"):code.index("private void references()")]
    assert "List<Function> all = new ArrayList<>(function.getCalledFunctions(monitor));\n            all.sort(Comparator.comparing(Function::getEntryPoint));\n            for (Function called : all) {\n" in calls
    # What came too late is counted as calls too, one by one, and not as the functions they start in.
    assert "left[2] += function.getCalledFunctions(monitor).size();" in calls
    assert code.count("getCalledFunctions") == 2 and not re.search(r"\b(?:Set|HashSet|HashMap|Collection)\b", re.sub(r"//.*|/\*.*?\*/", "", code))


def test_the_second_script_gives_no_address_to_what_lies_in_another_library():
    # Failed before, seen in the image: Ghidra gives an imported name an address in a block it makes up, and 33 of the 64 calls of a small
    # program said that they stay inside it. The block's name alone would let a file hide a call behind a section of that name.
    code = (EXPORT / "KnightContents.java").read_text(encoding="utf-8")
    assert "block != null && block.isExternalBlock() && block.isArtificial();" in code and 'return madeUp || !spaces.contains(address.getAddressSpace()) ? "null"' in code
    assert code.count('",\\"outside\\":" + to.equals("null")') == 1 and ".isExternal()" not in code


@pytest.mark.parametrize("folder", ["ghidra", "rea", "re-identify"])
def test_the_tools_user_can_enter_every_folder_a_copy_makes_in_the_image(folder):
    # Failed before: Docker gives a folder that a COPY makes the mode of the files, so /opt/knight stood without the bit that lets a
    # user in, and no script in it could be read. Only the first COPY into a folder makes it.
    lines = (REPO / "containers" / folder / "Dockerfile").read_text(encoding="utf-8").splitlines()
    last = lines[max(n for n, line in enumerate(lines) if line.startswith("FROM ")):]
    made: dict[str, str] = {}
    for line in last:
        found = re.fullmatch(r"COPY (?:--from=\S+ )?--chmod=(\d{4}) .* (/opt/knight/\S*)", line)
        if found is not None:
            into = found[2] if found[2].endswith("/") else found[2].rpartition("/")[0]
            for place in (into.rstrip("/"), "/opt/knight"):
                made.setdefault(place, found[1])
    assert made and {place: mode for place, mode in made.items() if int(mode, 8) & 0o111 != 0o111} == {}


# --- what the export costs, measured on knight-re by tests/live/test_ghidra_memory_live.py ------------------------


def test_the_measuring_programs_have_their_size_and_the_entry_takes_one(tmp_path):
    data = bigelf.build(64 * 1024)
    assert len(data) == 64 * 1024 and data == bigelf.build(64 * 1024) and len(bigelf.build(8 * 1024 * 1024)) == 8 * 1024 * 1024
    assert entry(tmp_path, data, WRITES).stdout == SMALL
    # Each of its two parts lies inside the file, and the code starts where the header says.
    at, count = struct.unpack_from("<Q", data, 32)[0], struct.unpack_from("<H", data, 56)[0]
    parts = [struct.unpack_from("<IIQQQQQQ", data, at + 56 * n) for n in range(count)]
    assert [(p[0], p[1]) for p in parts] == [(1, 5), (1, 4)] and parts[0][2] + parts[0][5] == parts[1][2] and parts[1][2] + parts[1][5] == len(data)
    assert struct.unpack_from("<Q", data, 24)[0] == bigelf.BASE + bigelf.CODE
    # The largest keeps under the export's cap of functions, so its export is whole and not cut.
    assert 48_000 < bigelf.functions(64 * 1024 * 1024) < parse.GHIDRA_MAX_FUNCTIONS


def test_every_function_of_a_measuring_program_is_reached_from_its_first():
    data = bigelf.build(256 * 1024)
    count = bigelf.functions(len(data))
    called = {0}
    for at in range(bigelf.CODE, bigelf.CODE + count * bigelf.FUNCTION, 4):
        word = struct.unpack_from("<I", data, at)[0]
        if (at - bigelf.CODE) % bigelf.FUNCTION < 32 and word >> 26 == 0x25:  # bl, among the first eight words
            jump = (word & 0x3FFFFFF) - ((word & 0x2000000) << 1)
            to, off = divmod(at + 4 * jump - bigelf.CODE, bigelf.FUNCTION)
            assert off == 0
            called.add(to)
    assert called == set(range(count))
    # The jump table of the first function leads to its own eight cases, each inside the function.
    table = bigelf.CODE + 4 * (2 + 2 + bigelf.CALLS + 6)
    places = [struct.unpack_from("<i", data, table + 4 * n)[0] for n in range(8)]
    assert places == [32 + 8 * n for n in range(8)] and all(struct.unpack_from("<I", data, table + p)[0] == 0x11000000 | (n + 1) << 10 for n, p in enumerate(places))


class Docked:
    """A stand-in for knight-re: its call answers what `ends` says once it was looked at, and its Docker reads two samples."""

    def __init__(self, ends) -> None:
        self.ends, self.calls, self.asked, self.seen = ends, [], [], threading.Event()

    def run(self, prof, argv, image, isolation, **more):
        self.calls.append((prof, argv, image, isolation, more))
        assert self.seen.wait(10)
        return self.ends(more["inputs"][0])

    def ask(self, *args):
        self.asked.append(args)
        if len(self.asked) == 1:
            return subprocess.CompletedProcess(args, 1, "", "no such container")
        if args[0] == "stats":
            return subprocess.CompletedProcess(args, 0, json.dumps({"MemUsage": "2.5GiB / 3.5GiB", "PIDs": "61"}), "")
        self.seen.set()
        return subprocess.CompletedProcess(args, 0, "Filesystem 1024-blocks Used Available Capacity Mounted on\nnone 1048576 409600 638976 40% /tmp\n", "")


def finished(code: int, stdout: bytes = b"", oom: bool = False) -> container.Outcome:
    return container.Outcome(proc=subprocess.CompletedProcess([], code, stdout, b""), seconds=61.2, memory=container.MemoryRecord(oom, ran_runtime="runsc"))


def ghidra() -> profile.Profile:
    return profile.read("re", "ghidra", REPO, "export")[0]


def test_the_gauge_runs_knights_own_call_and_reads_memory_tmp_processes_and_time():
    lines = [json.loads(row) for row in SMALL.splitlines()][:-1]

    def ends(given):
        lines[0]["artifact_sha256"] = given[1]
        body = b"".join(json.dumps(row, sort_keys=True, separators=(",", ":")).encode() + b"\n" for row in lines)
        trailer = {"functions_dropped": 0, "lines": len(lines), "sha256": hashlib.sha256(body).hexdigest(), "trailer": "end"}
        whole = body + json.dumps(trailer, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        return finished(0, fakebackend.framed([("export.jsonl", whole)], caps={"export.jsonl": parse.MAX_INPUT}))

    docked, data = Docked(ends), bigelf.build(64 * 1024)
    got = ghidragauge.measure(docked, docked.ask, ghidra(), "knight-ghidra:x", len(data), "re-gauge-1", pause=0.01, asked="contents")
    assert (got.ended, got.counted, got.seconds, got.size) == ("export", len(lines) - 1, 61.2, len(data))
    assert (got.peak("memory"), got.peak("tmp"), got.peak("pids"), got.beside_tmp) == (2560, 400, 61, 2160)
    [(prof, argv, image, isolation, more)] = docked.calls
    assert (argv, image, isolation.mode, isolation.isolation, isolation.lane) == (["ghidra", "contents"], "knight-ghidra:x", container.NONE, "gvisor", "re")
    assert more["inputs"] == [("artifact", hashlib.sha256(data).hexdigest(), data)] and more["timeout"] == prof.timeout_seconds == 1200
    # It looks at that one container and at no other, and changes nothing there.
    assert {args[0] for args in docked.asked} == {"stats", "exec"} and all(more["name"] in args for args in docked.asked)
    assert all(args[2:] == ("df", "-Pk", "/tmp") for args in docked.asked if args[0] == "exec")


@pytest.mark.parametrize(("outcome", "said"), [
    (finished(137, oom=True), "killed for memory, as Docker says, exit 137"),
    (finished(137), "exit 137: no word of the entry"),
    (finished(5), "exit 5: ghidra: Ghidra ran past its time"),
], ids=["killed", "killed-unsaid", "deadline"])
def test_a_measured_run_with_no_export_says_how_it_ended(outcome, said):
    docked = Docked(lambda given: outcome)
    got = ghidragauge.measure(docked, docked.ask, ghidra(), "knight-ghidra:x", 64 * 1024, "re-gauge-1", pause=0.01)
    assert got.ended.startswith(said) and got.counted == 0


def _of_the_file(tool: str, sha256: str) -> bytes:
    """What `tool` writes of a file of that hash, in the one file its wrapper frames."""
    if tool == "rea":
        head, answer = (REPO / "tests" / "fixtures" / "rea" / "elf-x86_64.txt").read_bytes().split(b"\n", 1)
        line = json.loads(head)
        answer = answer.replace(line["artifact_sha256"].encode(), sha256.encode())
        line |= {"artifact_sha256": sha256, "answer_sha256": hashlib.sha256(answer).hexdigest(), "answer_bytes": len(answer)}
        return json.dumps(line, separators=(",", ":")).encode() + b"\n" + answer
    said = (REPO / "tests" / "fixtures" / "re-identify" / "elf-x86_64.json").read_bytes()
    return said.replace(json.loads(said)["artifact_sha256"].encode(), sha256.encode())


@pytest.mark.parametrize(("tool", "argv", "limits"), [("rea", ["rea", "functions", "0"], (3584, 1024, 256)), ("re-identify", ["re-identify"], (1536, 16, 64))])
def test_the_gauge_measures_the_other_two_tools_by_their_own_call_and_record(tool, argv, limits):
    """It asked Ghidra's profile and reader whatever the image was, and stopped at re-identify's profile, which names no /tmp of its own."""
    held = ghidragauge.GAUGED[tool]
    prof = profile.read("re", tool, REPO, held.catalog_profile)[0]
    [(member, rule)] = prof.data["output"].items()
    docked = Docked(lambda given: finished(0, fakebackend.framed([(member, _of_the_file(tool, given[1]))], caps={member: rule["max_bytes"]})))
    got = ghidragauge.measure(docked, docked.ask, prof, f"knight-{tool}:x", 64 * 1024, "re-gauge-1", pause=0.01, tool=tool, asked="functions" if tool == "rea" else None)
    assert (got.ended, got.limits) == (held.done, limits) and got.counted >= 1
    assert docked.calls[0][1] == argv and docked.calls[0][4]["timeout"] == prof.timeout_seconds
    # Its own words for its own endings, and a record of another file is no measurement.
    code = min({"rea": parse.REA_ENDINGS, "re-identify": parse.IDENTIFY_ENDINGS}[tool])
    ended = Docked(lambda given: finished(code))
    assert ghidragauge.measure(ended, ended.ask, prof, "x", 64 * 1024, "re-gauge-1", pause=0.01, tool=tool).ended == f"exit {code}: {held.ending(code)}"
    other = Docked(lambda given: finished(0, fakebackend.framed([(member, _of_the_file(tool, "0" * 64))], caps={member: rule["max_bytes"]})))
    assert ghidragauge.measure(other, other.ask, prof, "x", 64 * 1024, "re-gauge-1", pause=0.01, tool=tool).ended == f"an {held.done} of another file"


def _shipped(tool: str) -> profile.Profile:
    return profile.read("re", tool, REPO, ghidragauge.GAUGED[tool].catalog_profile)[0]


def _pair(tool: str, question: str | None = None, **changed) -> tuple[ghidragauge.Reading, ghidragauge.Reading]:
    """A run of 64 MiB with every limit whole and the same with four fifths of them, `changed` in the second alone."""
    prof, held = _shipped(tool), ghidragauge.GAUGED[tool]
    size, seen = 64 * ghidragauge.MIB, (ghidragauge.Sample(700, 90, 30),)
    full = ghidragauge.Reading(size, ghidragauge.limits(prof), seen, 300.0, held.done, held.least(size) + 5, 1000, question)
    return full, dataclasses.replace(full, **{"limits": ghidragauge.limits(ghidragauge.four_fifths(prof)), "seconds": 420.5, **changed})


def _line(tool: str, *pairs, release: str = "release-20261130.0") -> str:
    return ghidragauge.line(tool, _shipped(tool), list(pairs), "2027-01-02", f"sha256:{'a' * 64}", "b" * 16, release)


ONE = {"ghidra": "contents", "rea": "functions", "re-identify": None}


@pytest.mark.parametrize("tool", ONE)
@pytest.mark.parametrize(("changed", "why"), [
    ({"counted": -1}, "it counted"), ({"work": 500}, "it did 500 of the work, and 1000 with the limits whole"), ({"size": 8}, "not the same question"),
    ({"asked": "another"}, "not the same question"), ({"limits": (1, 1, 1)}, "not the same question"), ({"ended": "exit 5"}, "exit 5"), ({"samples": ()}, "nothing was seen")])
def test_a_run_with_four_fifths_that_did_less_than_the_whole_one_earns_no_line(tool, changed, why):
    """Failed before: that run, the one the line is printed from, was held to its exit alone, so a tool that gave up early for
    want of memory and still ended well earned it."""
    full, less = _pair(tool, ONE[tool])
    assert ghidragauge.falls_short(tool, full, less) is None
    changed = {**changed, **({"counted": full.counted - 1} if "counted" in changed else {})}
    said = ghidragauge.falls_short(tool, *_pair(tool, ONE[tool], **changed))
    assert said is not None and why in said, said
    with pytest.raises(ValueError, match="no line: "):
        _line(tool, _pair(tool, ONE[tool], **changed))


def test_one_function_less_than_the_whole_run_is_less_though_it_is_more_than_an_honest_run_needs():
    full, _ = _pair("ghidra", "contents")
    said = ghidragauge.falls_short("ghidra", full, _pair("ghidra", "contents", counted=full.counted - 1)[1])
    assert said == f"it counted {full.counted - 1}, and {full.counted} with the limits whole" and full.counted - 1 > ghidragauge.GAUGED["ghidra"].least(full.size)


def test_only_a_tool_that_ends_by_its_own_clock_may_come_a_tenth_short_of_the_answers():
    assert [ghidragauge.falls_short(tool, *_pair(tool, ONE[tool], work=900, left=100)) is None for tool in ONE] == [True, True, False]
    assert "it did 899 of the work" in ghidragauge.falls_short("ghidra", *_pair("ghidra", "contents", work=899, left=101))
    # With nothing left there is no clock to blame: what is missing failed, and want of memory can be why.
    assert all("it did 999 of the work" in ghidragauge.falls_short(tool, *_pair(tool, ONE[tool], work=999)) for tool in ONE)
    assert "it did 899 of the work" in ghidragauge.falls_short("rea", *_pair("rea", "functions", work=899, left=101))
    # Ghidra's decompiler is a program of its own. One that was killed leaves the export whole in form, a tenth of its code or less gone,
    # and Ghidra says so by a count alone. Failed before: such a pair gave a line, since a run with something left may come a tenth short.
    assert ghidragauge.falls_short("ghidra", *_pair("ghidra", "contents", work=950, left=50, lost=3)) == "it says itself that it failed at 3 of its work, and at 0 with the limits whole"
    nothing = [dataclasses.replace(r, counted=0, work=0, asked="other_file") for r in _pair("rea")]
    assert ghidragauge.falls_short("rea", *nothing) == "neither run counted anything"


def test_a_rea_run_whose_analysis_ate_the_time_earns_no_line_though_it_ended_well():
    """Failed before: no question is begun after 700 seconds, so both runs can end well with nothing asked, and 0 equals 0."""
    late = [dataclasses.replace(r, work=0, left=49000, idle=("list_procedures", "analyze_function")) for r in _pair("rea", "functions")]
    assert ghidragauge.falls_short("rea", *late) == "list_procedures, analyze_function got no answer with the limits whole"
    assert "analyze_function got no answer with four fifths" in ghidragauge.falls_short("rea", *_pair("rea", "functions", idle=("analyze_function",)))
    # Of the questions that need no Ghidra many are about another format, so there the same ones stay without an answer.
    plain = [dataclasses.replace(r, counted=0, asked="program_file", idle=("inspect_pe_imports",)) for r in _pair("rea")]
    assert ghidragauge.falls_short("rea", *plain) is None
    assert ghidragauge.falls_short("rea", plain[0], dataclasses.replace(plain[1], idle=())) == "other questions got no answer than with the limits whole"


def test_a_run_past_four_fifths_of_its_time_is_told_as_that_and_as_one_that_ended_in_part():
    with pytest.raises(ValueError, match="contents: 1050 of 1200 seconds, more than four fifths, and it ended in part, 7 left, so by its own clock"):
        _line("ghidra", _pair("ghidra", "contents", seconds=1049.5, left=7))
    with pytest.raises(ValueError, match="721 of 720 seconds, more than four fifths$"):
        _line("re-identify", _pair("re-identify", seconds=720.5))


def test_what_a_record_with_contents_and_one_of_functions_say_was_done():
    """Failed before: the sum over Ghidra's contents took their hash with it and raised, and it counted what was left as done."""
    [record] = parse.ghidra_json_v1((REPO / "tests" / "fixtures" / "ghidra" / "contents.jsonl").read_bytes())
    ghidra, rea, held = ghidragauge.GAUGED["ghidra"], ghidragauge.GAUGED["rea"], record["contents"]
    assert ghidra.work(record) == sum(held[k] for k in ("string", "type", "call", "reference", "code")) > 0
    fewer = {**record, "contents": {**held, "code": held["code"] - 1, "code_left": held["code_left"] + 1}}
    assert (ghidra.work(fewer), ghidra.left(fewer)) == (ghidra.work(record) - 1, ghidra.left(record) + 1)
    assert ghidra.work({**record, "contents": None}) == ghidra.left({**record, "contents": None}) == 0
    [asked] = parse.rea_evidence_v1((REPO / "tests" / "fixtures" / "rea" / "functions.txt").read_bytes())
    assert (rea.work(asked), rea.left(asked), rea.idle(asked)) == (7, 27, ())
    nothing = {**asked, "asked": [{**row, "answered": 0, "over": 0, "unasked": 12} for row in asked["asked"]]}
    assert (rea.work(nothing), len(rea.idle(nothing))) == (0, 4)
    # An answer too long to keep was given all the same.
    assert rea.idle({**asked, "asked": [{**row, "answered": 0, "over": 1} for row in asked["asked"]]}) == ()


def test_ghidras_contents_go_through_the_measured_call_whole():
    data = (REPO / "tests" / "fixtures" / "ghidra" / "contents.jsonl").read_bytes()
    rows = data.splitlines(keepends=True)
    end = next(n for n, row in enumerate(rows) if b'"trailer":"end"' in row)

    def ends(given):
        body = b"".join([rows[0].replace(json.loads(rows[0])["artifact_sha256"].encode(), given[1].encode()), *rows[1:end]])
        trailer = {**json.loads(rows[end]), "sha256": hashlib.sha256(body).hexdigest()}
        whole = body + json.dumps(trailer, sort_keys=True, separators=(",", ":")).encode() + b"\n" + b"".join(rows[end + 1:])
        return finished(0, fakebackend.framed([("export.jsonl", whole)], caps={"export.jsonl": len(whole)}))

    docked = Docked(ends)
    got = ghidragauge.measure(docked, docked.ask, ghidra(), "knight-ghidra:x", 64 * 1024, "re-gauge-1", pause=0.01, asked="contents")
    [record] = parse.ghidra_json_v1(data)
    assert (got.ended, got.counted, got.work, got.left) == ("export", len(record["functions"]), ghidragauge.GAUGED["ghidra"].work(record), ghidragauge.GAUGED["ghidra"].left(record))


def test_no_line_without_a_pair_or_from_runs_under_other_limits_or_of_a_smaller_program():
    full, less = _pair("ghidra", "contents")
    small = [dataclasses.replace(r, size=8 * ghidragauge.MIB) for r in (full, less)]
    for pairs in ([], [(less, less)], [tuple(small)]):
        with pytest.raises(ValueError, match="no line: a pair of runs of 64 MiB"):
            _line("ghidra", *pairs)


def test_the_dearest_questions_are_read_from_the_runs_and_not_from_a_word_in_a_table():
    """Failed before: the table named one question for each tool, and nobody had compared."""
    def ran(asked, memory, tmp, pids, seconds):
        return ghidragauge.Reading(8 * ghidragauge.MIB, (3584, 1024, 256), (ghidragauge.Sample(memory, tmp, pids),), seconds, "overview", 6000, 1, asked)

    runs = [ran("cheap", 900, 100, 40, 60.0), ran("heavy", 2000, 100, 40, 100.0), ran("slow", 1000, 100, 42, 500.0)]
    assert [r.asked for r in ghidragauge.dearest(runs)] == ["heavy", "slow"]
    # One within a tenth of the highest is not measured beside it.
    assert [r.asked for r in ghidragauge.dearest([*runs[:2], ran("slow", 1000, 100, 42, 111.0)])] == ["heavy"]
    assert [r.asked for r in ghidragauge.dearest([ran(None, 1, 1, 1, 1.0)])] == [None]
    unseen = dataclasses.replace(runs[0], samples=(), seconds=3.0)
    assert ghidragauge.gave_up("rea", unseen) is None and [r.asked for r in ghidragauge.dearest([unseen, runs[1]])] == ["heavy"]


def test_each_question_a_call_may_ask_is_asked_by_name_in_the_measured_call():
    for tool in ("ghidra", "rea"):
        prof = _shipped(tool)
        assert len(ghidragauge.actions(prof)) > 1, tool
        for asked in ghidragauge.actions(prof):
            docked = Docked(lambda given: finished(137))
            got = ghidragauge.measure(docked, docked.ask, prof, "x", 64 * 1024, "re-gauge-1", pause=0.01, tool=tool, asked=asked)
            assert got.asked == asked and docked.calls[0][1][1] == asked, (tool, asked)
            # The driver refuses the one question with no address, and an address with any question that takes none.
            if tool == "rea":
                assert docked.calls[0][1][2] == ("4198400" if asked == "one_address" else "0"), asked
    driver = (REPO / "containers" / "rea" / "driver" / "driver.mjs").read_text(encoding="utf-8")
    assert '(address !== 0n && !TAKES_ADDRESS.includes(action)) || (address === 0n && action === "one_address")) throw new Refused("usage");' in driver
    assert struct.unpack_from("<Q", bigelf.build(64 * 1024), 24)[0] == 4198400, "the address is the made program's own entry"
    assert ghidragauge.actions(_shipped("re-identify")) == []
    # Two of REA's read the file with no engine, so no count of functions is asked of them, and one of every other.
    full, _ = _pair("rea", "functions")
    for asked in ghidragauge.actions(_shipped("rea")):
        assert (ghidragauge.gave_up("rea", dataclasses.replace(full, counted=0, asked=asked)) is None) == (asked in parse.REA_WITHOUT_GHIDRA), asked


def test_a_line_names_the_questions_that_were_measured_and_only_ones_the_profile_offers():
    prof = _shipped("rea")
    body = yaml.safe_dump(prof.data)
    line = _line("rea", _pair("rea", "functions"), _pair("rea", "whole_program", seconds=500.0))
    assert ", asked functions and whole_program, finished" in line and "in 500 of 1200 seconds" in line
    assert ghidragauge.unmeasured(f"{line}\n{body}", "b" * 16) is None
    for wrong in ("", ", asked another,", ", asked functions and functions,", ", asked functions and another,"):
        assert ghidragauge.unmeasured(f"{line}\n{body}".replace(", asked functions and whole_program,", wrong), "b" * 16) == "it does not name the questions that cost the most", wrong
    short = _line("rea", _pair("rea", "functions", work=950, left=50))
    assert ", asked functions, finished in part with 2867 of" in short and ghidragauge.unmeasured(f"{short}\n{body}", "b" * 16) is None and "in part" not in line
    # A tool that is asked nothing by name has none to name.
    line, body = _line("re-identify", _pair("re-identify")), yaml.safe_dump(_shipped("re-identify").data)
    assert "a program full of symbols of 64 MiB finished with" in line and ghidragauge.unmeasured(f"{line}\n{body}", "b" * 16) is None
    assert ghidragauge.unmeasured(f"{line}\n{body}".replace("MiB finished", "MiB, asked functions, finished"), "b" * 16) == "it does not name the questions that cost the most"
    assert ghidragauge.unmeasured(f"{line}\n{body}".replace("program full of symbols", "plain program"), "b" * 16) == "measured with another tool's program"


def _identify() -> ModuleType:
    """containers/re-identify/identify.py as a module, with no bytecode written in its build folder: a __pycache__ there
    moves the folder's hash, so images.source_sha256 refuses it for every later test on the machine."""
    spec = importlib.util.spec_from_file_location("identify_for_the_gauge", REPO / "containers" / "re-identify" / "identify.py")
    assert spec is not None and spec.loader is not None
    identify = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(identify)
    finally:
        sys.dont_write_bytecode = before
    return identify


def test_loading_re_identifys_program_leaves_no_build_folder_holding_bytecode():
    # Failed before: the load below wrote containers/re-identify/__pycache__, and every later test that hashed the
    # folder on that machine refused it.
    _identify()
    held = [name for name in layout.holding(REPO) if (layout.folder(name, REPO) / "__pycache__").exists()]
    assert held == [], f"build folders holding __pycache__: {held}"


def test_re_identify_is_measured_on_a_library_of_symbols_its_own_reader_walks_whole():
    """Failed before: it was measured on Ghidra's program, which has no symbol, no section table and no dynamic table."""
    identify = _identify()
    for size in (64 * 1024, 8 * ghidragauge.MIB + 3):
        data = ghidragauge.GAUGED["re-identify"].build(size)
        count = bigelf.symbol_count(size)
        assert len(data) == size and identify.claimed(data) == {"sections": 5, "segments": 2, "dynamic": 1, "dynamic_symbols": count}
        assert not identify.wx_segment(data, "elf") and count * bigelf.SYMBOL > size * 4 // 5
        # Every symbol but the empty first has a name in the table, of the length said.
        table, names = data.index(b"\0knight_measuring_symbol_") + 1, set()
        first = data.index(struct.pack("<IBBHQQ", 1, 0x12, 0, 1, bigelf.BASE, 4))
        for n in range(count - 1):
            at = table + struct.unpack_from("<I", data, first + n * bigelf.SYMBOL)[0] - 1
            names.add(data[at:data.index(b"\0", at)])
        assert {len(name) for name in names} == {bigelf.NAME - 1} and len(names) == bigelf.NAMES
    assert bigelf.symbol_count(64 * ghidragauge.MIB) > 2_700_000


def test_each_tool_of_the_lane_is_measured_and_a_run_that_followed_nothing_is_none():
    # A pair for each profile, since REA has two and a map by tool kept whichever the folder listed last.
    lane = {tuple(path.name.split(".")[:2]) for path in (REPO / "profiles" / "re").glob("*.yaml")}
    gauged = {(tool, held.catalog_profile) for tool, held in ghidragauge.GAUGED.items()}
    # Each tool is measured by one profile. REA's unpack, which takes the files out of a package, has no measuring run here yet.
    assert {tool for tool, _ in lane} == set(ghidragauge.GAUGED) and gauged <= lane and lane - gauged == {("rea", "unpack")}
    size = 64 * ghidragauge.MIB
    assert [ghidragauge.GAUGED[tool].least(size) for tool in ("ghidra", "rea", "re-identify")] == [bigelf.functions(size) * 9 // 10, bigelf.functions(size) // 2, 1]
    assert f"GHIDRA_HEADLESS_MAXMEM={ghidragauge.GAUGED['rea'].heap // 1024}G" in (REPO / "containers/rea" / "Dockerfile").read_text(encoding="utf-8")


def test_a_tool_with_no_java_has_no_heap_in_its_budget():
    seen = ghidragauge.Reading(64 * ghidragauge.MIB, (1024, 16, 64), (ghidragauge.Sample(300, 0, 9),), 5.0, "record", 1)
    says = ghidragauge.budget(seen, True, ghidragauge.GAUGED["re-identify"].heap)
    assert "heap" not in says and "Java" not in says and "leaves 880 for the reader and gVisor" in says and "708 MiB to spare" in says


def test_the_budget_says_whether_the_heap_a_full_tmp_and_the_rest_fit_at_once():
    prof = ghidra()
    assert ghidragauge.limits(prof) == (3584, 1024, 256) and ghidragauge.limits(ghidragauge.four_fifths(prof)) == (2867, 819, 204)
    assert f"GHIDRA_HEADLESS_MAXMEM={ghidragauge.HEAP // 1024}G" in (FOLDER / "Dockerfile").read_text(encoding="utf-8")
    seen = ghidragauge.Reading(64 * ghidragauge.MIB, (3584, 1024, 256), (ghidragauge.Sample(2700, 300, 60), ghidragauge.Sample(2650, 20, 61)), 700.0, "export", 9)
    says = ghidragauge.budget(seen, True)
    assert "leaves 384 for" in says and "2630 MiB beside /tmp" in says and "IT DOES NOT ADD UP, 70 MiB too many" in says
    free = ghidragauge.budget(seen, False)
    assert "leaves 1408 for" in free and "2700 MiB beside /tmp" in free and "884 MiB to spare" in free
    assert not ghidragauge.adds_up(seen, True) and ghidragauge.adds_up(seen, False)
    # Nothing seen is no room to spare.
    assert not any(ghidragauge.adds_up(ghidragauge.Reading(4, (3584, 1024, 256), (), 1.0, "export", 9), counts) for counts in (True, False))
    assert "none" in ghidragauge.table([ghidragauge.Reading(4, (1, 1, 1), (), None, "no end of its own")])


@pytest.mark.parametrize("tool", ["ghidra", "rea", "re-identify"])
def test_the_line_a_finished_run_prints_is_the_line_the_profile_may_take(tool):
    prof, _where, raw = profile.read("re", tool, REPO, ghidragauge.GAUGED[tool].catalog_profile)
    pair = _pair(tool, ONE[tool], seconds=prof.timeout_seconds * 3 / 4 - 0.8)
    # Without either line, so the test holds on the day the profile carries a true one too.
    body = "\n".join(row for row in raw.decode().splitlines() if "NOT MEASURED" not in row and not row.startswith("# MEASURED:"))
    for release, why in (("release-20261123.1", None), ("release-UNKNOWN", "one line in the form of MEASURED")):
        assert ghidragauge.unmeasured(_line(tool, pair, release=release) + "\n" + body, "b" * 16) == why


def test_what_was_measured_on_another_build_folder_counts_no_more(tmp_path):
    # The line named an image and nothing held it to one, so it outlived a new Ghidra.
    for name in ("containers/ghidra", "sandbox/wrapper", "profiles/re"):
        shutil.copytree(REPO / name, tmp_path / name)
    now = ghidragauge.folder(tmp_path)
    assert now == ghidragauge.folder(REPO) and re.fullmatch(r"[0-9a-f]{16}", now)
    with (tmp_path / "containers/ghidra" / "README.md").open("a") as page:
        page.write("a word\n")
    assert ghidragauge.folder(tmp_path) == now
    seen = {now}
    for name in ("containers/ghidra/Dockerfile", "containers/ghidra/tool.lock", "containers/ghidra/export/entry.sh", "containers/ghidra/export/analyzers.txt", "sandbox/wrapper/main.go",
                 "containers/ghidra/check/KnightDecompileOne.java", "containers/ghidra/gradle-signing-key.asc"):
        with (tmp_path / name).open("a") as held:
            held.write("\n")
        seen.add(ghidragauge.folder(tmp_path))
    assert len(seen) == 8


@pytest.mark.parametrize("tool", ONE)
def test_another_question_argument_or_limit_in_the_profile_wants_a_new_measuring_run_and_a_comment_none(tool, tmp_path):
    """Failed before: a question added to a profile left the old line true, though nobody had asked it."""
    for name in (f"containers/{tool}", "sandbox/wrapper", "profiles/re"):
        shutil.copytree(REPO / name, tmp_path / name)
    where = tmp_path / "profiles" / "re" / f"{tool}.{ghidragauge.GAUGED[tool].catalog_profile}.yaml"
    text, now = where.read_text(encoding="utf-8"), ghidragauge.folder(tmp_path, tool)
    assert now == ghidragauge.folder(REPO, tool)
    where.write_text("# a word\n" + "\n".join(row for row in text.splitlines() if not row.startswith("#")) + "\n", encoding="utf-8")
    assert ghidragauge.folder(tmp_path, tool) == now
    changes = [("timeout_seconds: ", "timeout_seconds: 1"), ("pids: ", "pids: 1"), ("capabilities: []", "capabilities: [CHOWN]")]
    if ghidragauge.actions(_shipped(tool)):
        changes.append(("    values: [binary_overview, " if tool == "rea" else "action: {type: enum, values: [", None))
    for old, new in changes:
        assert text.count(old) == 1, old
        where.write_text(text.replace(old, new or f"{old}an_eighth, "), encoding="utf-8")
        assert ghidragauge.folder(tmp_path, tool) != now, old


def test_the_measuring_run_opens_at_the_one_word_of_the_maintainers_yes_and_at_no_other():
    # Failed before, any word in KNIGHT_GHIDRA_IMAGE opened the first test, which fills a box on knight-re as the owner's
    # yes allows, and its reason did not say so.
    right = {"KNIGHT_RE_TESTS": "1", "KNIGHT_RE_MEMORY": "the-maintainer-said-yes"}
    assert ghidragauge.opens(right, "darwin")
    for wrong in ("", "1", "no", "yes", "the-maintainer", "the-maintainer-said-no", "the maintainer said yes", "THE-MAINTAINER-SAID-YES", "the-maintainer-said-yes ", "the-maintainer-says-yes",
                  "refused, not the-maintainer-said-yes", "the-maintainer-said-yes,yes"):
        assert not ghidragauge.opens(right | {"KNIGHT_RE_MEMORY": wrong}, "darwin"), wrong
    assert not ghidragauge.opens({"KNIGHT_RE_TESTS": "1", "KNIGHT_GHIDRA_IMAGE": "any"}, "darwin")
    assert not ghidragauge.opens(right, "linux") and not ghidragauge.opens(right | {"KNIGHT_RE_TESTS": "0"}, "darwin")
    # The test that runs Ghidra wants its image by the full id as well, which stands once the owner's 4b has let it be built.
    assert ghidragauge.names_an_image({"KNIGHT_GHIDRA_IMAGE": "sha256:" + "a" * 64})
    for wrong in ("", "any", "sha256:" + "a" * 63, "sha256:" + "A" * 64, "knight-ghidra:dev", "sha256:" + "a" * 64 + "\n"):
        assert not ghidragauge.names_an_image({"KNIGHT_GHIDRA_IMAGE": wrong}), wrong
    # Each tool has its own, so the yes to one image measures no other.
    named = {tool: {ghidragauge.image_key(tool): "sha256:" + "a" * 64} for tool in ghidragauge.GAUGED}
    assert [[ghidragauge.names_an_image(named[one], tool) for tool in named] for one in named] == [[True, False, False], [False, True, False], [False, False, True]]


def test_the_measuring_run_needs_the_image_the_owner_agreed_to_and_never_asks_the_gate():
    source = (REPO / "tests" / "live" / "test_ghidra_memory_live.py").read_text(encoding="utf-8")
    assert "pytestmark = pytest.mark.skipif(\n    not gauge.opens(os.environ, sys.platform),\n" in source
    assert "marks=pytest.mark.skipif(not gauge.names_an_image(os.environ, name), reason=" in source and source.count("image the maintainer agreed to\")") == 1
    assert "set KNIGHT_RE_TESTS=1 on a Mac" in source and "once the maintainer agrees that the test fills the machine's memory" in source
    assert "assert image_id == os.environ[gauge.image_key(tool)]" in source and '("re-identify", "ghidra", "rea")])\n' in source
    # The image is held to that id before a program is made or a call starts.
    measured = source[source.index("def test_a_tools_limits_hold"):]
    # Three times: before and after the measuring runs, and before the run whose decompiler is killed.
    assert source.count("images.image_id(tag, daemon=machine)") == 3 and '"--pull", "never", ALPINE' in source
    assert measured.index("assert image_id ==") < measured.index("gauge.measure(") and "run.execute" not in source and "gate." not in source
    hurt = source[source.index("def test_an_export_whose_decompiler_was_killed"):]
    assert hurt.index("assert images.image_id(tag, daemon=machine) == os.environ[gauge.image_key(\"ghidra\")]") < hurt.index("gauge.measure(")
