"""The idle nuclei image folder: a pinned image folder with no tool lock, no trust row and no
profile, which only the daily tool freshness job builds. Nothing here builds, pulls or runs the image."""

import datetime
import importlib.util
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from knight import supply, tools

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "containers/nuclei"
# The only instructions the folder's Dockerfile may hold (plan Decision 11): a base by digest, the files Knight adds,
# a user that is not root and the entrypoint. No `RUN` and no `ADD`, so the build runs and fetches nothing.
ALLOWED = ("FROM", "COPY", "USER", "ENTRYPOINT")
# The catalog's nuclei entry as it once was: no wrapper and no code key, and grandfathered until M6.
ENTRY = {
    "lanes": ["infra"],
    "class": "scan",
    "status": "current",
    "grandfathered": "M6",
    "origin": "third_party",
    "license": "MIT",
    "upstream": "https://github.com/projectdiscovery/nuclei",
    "profiles": {"detect": "scan", "default-logins": "exploit", "kev-verify": "exploit"},
    "profile_never_auto": {"default-logins": ["credential_use"]},
    "last_reviewed": datetime.date(2026, 10, 13),
}


def _pins():
    """scripts/pins.py, the module the daily job and the pin check read the build folders from."""
    sys.path.insert(0, str(ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location("pins_nuclei_idle", ROOT / "scripts" / "pins.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # dataclasses look their module up by name
    spec.loader.exec_module(mod)
    return mod


def dockerfile_problems(folder: Path) -> list[str]:
    """What keeps the Dockerfile in `folder` from being an idle pinned folder's: a base not pinned by digest, a `RUN`
    or `ADD` that fetches (supply's own checks), any instruction outside `ALLOWED`, a `USER` that is root, or an
    `ENTRYPOINT` not in exec form."""
    found = supply._digest_bases(folder) + supply._fetches(folder)
    lines = [line for line in supply._logical_lines((folder / "Dockerfile").read_text(encoding="utf-8"))
             if line and not line.startswith("#")]
    for line in lines:
        word = line.split(" ", 1)[0].upper()
        if word not in ALLOWED:
            found.append(f"{word} is not one of {', '.join(ALLOWED)}: {line}")
        rest = line.split(" ", 1)[1] if " " in line else ""
        if word == "USER" and rest.split(":")[0] in ("", "0", "root"):
            found.append(f"USER is root: {line}")
        if word == "ENTRYPOINT" and not rest.startswith("["):
            found.append(f"ENTRYPOINT is not in exec form: {line}")
    if not any(line.split(" ", 1)[0].upper() == "USER" for line in lines):
        found.append("no USER line, so the image runs as root")
    return found


def test_the_nuclei_folder_holds_no_tool_lock_and_has_no_trust_row():
    assert (FOLDER / "Dockerfile").is_file()
    lock = FOLDER / supply.LOCK
    assert not lock.exists() and not lock.is_symlink()
    assert "nuclei" not in {row.tool for row in supply.trust_rows()}
    assert "nuclei" not in re.findall(r"[a-z0-9-]+", (ROOT / "config" / "supply" / "trust.yaml").read_text().lower())
    assert "nuclei" not in supply.locked_folders() and "nuclei" not in supply.locked_folders().values()
    # No Go module either, so the folder is no Go build (GO_FOLDERS) and fetches no module.
    assert not (FOLDER / "go.mod").exists() and not (FOLDER / "go.sum").exists()
    assert supply.lock_problems() == []


def test_a_tool_lock_in_the_nuclei_folder_is_a_lock_problem(tmp_path):
    # The check that keeps the folder lockless: a lock in it, with no trust row behind it, is refused by name.
    for name in ("catalog", "config"):
        shutil.copytree(ROOT / name, tmp_path / name, ignore=shutil.ignore_patterns("__pycache__"))
    (tmp_path / "containers/nuclei").mkdir(parents=True)
    (tmp_path / "containers/nuclei" / "Dockerfile").write_bytes((FOLDER / "Dockerfile").read_bytes())
    (tmp_path / "containers/nuclei" / supply.LOCK).write_text("{}\n")
    found = supply.lock_problems(tmp_path)
    assert any(problem.startswith("containers/nuclei/tool.lock: nuclei has no trust row") for problem in found), found


def test_the_consent_screen_lists_no_nuclei_folder():
    # The daily tool freshness job builds every Dockerfile folder pins.build_files finds, and the pin check holds
    # each one to a Dependabot line; the nuclei folder is one of them.
    pins = _pins()
    assert ("containers/nuclei", "containers/nuclei/Dockerfile") in pins.build_files(ROOT)
    assert pins.dependabot_gaps(ROOT) == []
    # knight tools install builds only what the consent screen lists, and the screen names no nuclei tool.
    shown = supply.screen()
    assert "nuclei" not in [t["tool"] for t in shown.tools]
    assert "nuclei" not in shown.text.lower()
    # knight tools build builds only the folders a runnable profile names, and none names nuclei.
    assert "nuclei" not in tools.folders() and "nuclei" not in tools.third_party()


def test_the_catalog_nuclei_entry_is_unchanged_and_has_no_wrapper_or_code_key():
    entry = tools.catalog()["nuclei"]
    assert entry == ENTRY
    assert "wrapper" not in entry and "code" not in entry
    # Read as plain YAML too, so a key the catalog reader would drop cannot hide.
    raw = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]["nuclei"]
    assert set(raw) == set(ENTRY)


def _tracked(*patterns: str) -> list[Path]:
    out = subprocess.run(["git", "ls-files", "-z", "--", *patterns], cwd=ROOT, capture_output=True, check=True)
    return [ROOT / name for name in out.stdout.decode().split("\0") if name]


def test_no_profile_file_and_no_compose_file_names_nuclei():
    profiles = sorted((ROOT / "profiles").rglob("*"))
    assert [p for p in profiles if p.is_file()], "no profile files were read"
    for path in profiles:
        if path.is_file():
            assert "nuclei" not in path.name.lower(), path
            assert "nuclei" not in path.read_text(encoding="utf-8").lower(), path
    composes = _tracked("*compose*.yml", "*compose*.yaml")
    assert ROOT / "lab" / "compose.yaml" in composes
    for path in composes:
        assert "nuclei" not in path.read_text(encoding="utf-8").lower(), path


def test_the_nuclei_dockerfile_has_every_from_pinned_by_digest_and_no_run_or_add_that_fetches():
    assert dockerfile_problems(FOLDER) == []
    froms = [line for line in supply._logical_lines((FOLDER / "Dockerfile").read_text(encoding="utf-8"))
             if line.startswith("FROM ")]
    assert froms and all(supply.DIGEST_REF.fullmatch(line.split(" ")[1]) for line in froms)


PINNED = "FROM projectdiscovery/nuclei:v3.11.1@sha256:" + "0" * 64
STAND_INS = {
    "a base by tag alone": "FROM projectdiscovery/nuclei:v3.11.1\nUSER 65534:65534\nENTRYPOINT [\"nuclei\"]\n",
    "a fetching RUN": PINNED + "\nRUN curl -fsSL https://example.invalid/nuclei.zip -o /n.zip\nUSER 65534:65534\n",
    "an apk RUN": PINNED + "\nRUN apk add --no-cache nuclei\nUSER 65534:65534\n",
    "an ADD of a URL": PINNED + "\nADD https://example.invalid/nuclei.zip /n.zip\nUSER 65534:65534\n",
    "an ADD of a git address": PINNED + "\nADD git@example.invalid:o/nuclei.git /src\nUSER 65534:65534\n",
    "a RUN here-document": PINNED + "\nRUN <<EOF\nwget https://example.invalid/t\nEOF\nUSER 65534:65534\n",
    "a RUN that fetches nothing": PINNED + "\nRUN [\"/bin/true\"]\nUSER 65534:65534\n",
    "a COPY from an image by tag": PINNED + "\nCOPY --from=alpine:3 /bin/sh /bin/sh\nUSER 65534:65534\n",
    "no USER line": PINNED + "\nENTRYPOINT [\"nuclei\"]\n",
    "a root USER": PINNED + "\nUSER root\nENTRYPOINT [\"nuclei\"]\n",
    "a shell-form ENTRYPOINT": PINNED + "\nUSER 65534:65534\nENTRYPOINT nuclei -update\n",
}


@pytest.mark.parametrize("what", sorted(STAND_INS))
def test_the_dockerfile_check_refuses_each_stand_in(tmp_path, what):
    folder = tmp_path / "nuclei"
    folder.mkdir()
    (folder / "Dockerfile").write_text(STAND_INS[what])
    assert dockerfile_problems(folder), what


def test_the_dockerfile_check_passes_the_stand_in_it_is_built_from(tmp_path):
    # So each refusal above is for the line it adds.
    folder = tmp_path / "nuclei"
    folder.mkdir()
    (folder / "Dockerfile").write_text(PINNED + "\nUSER 65534:65534\nENTRYPOINT [\"nuclei\"]\n")
    assert dockerfile_problems(folder) == []
