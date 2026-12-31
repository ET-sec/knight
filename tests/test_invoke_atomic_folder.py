"""The invoke-atomic image folder and the pin check for an upstream that signs nothing.

None of invoke-atomic's upstreams signs a release in a form Knight checks, so its trust row is kind none
and the folder is held by its pins alone: every file the build fetches is one ADD --checksum line whose address and
SHA-256 are an artifact of containers/invoke-atomic/tool.lock (supply._checked_adds), no RUN fetches, every base is pinned by
digest. The tests below hold that check to each way a Dockerfile could step around it, and hold the image's entry point
and allowlist to the lane's rules: one allowlisted test, its cleanup always, one SSH session closed in every case, no
prerequisite fetch and no WinRM.
"""
from __future__ import annotations

import hashlib
import importlib.util
import re
import shutil
from pathlib import Path

import pytest
import yaml

from knight import parse, supply

REPO = Path(__file__).resolve().parents[1]
FOLDER = REPO / "containers/invoke-atomic"
FIXTURE = REPO / "tests" / "fixtures" / "invoke-atomic" / "T1082.yaml"


def row() -> supply.TrustRow:
    [found] = [r for r in supply.trust_rows(REPO) if r.tool == "invoke-atomic"]
    return found


def copy(tmp_path: Path) -> Path:
    shutil.copytree(FOLDER, tmp_path / "invoke-atomic")
    return tmp_path / "invoke-atomic"


def dockerfile(folder: Path) -> str:
    return (folder / "Dockerfile").read_text(encoding="utf-8")


def rewrite(folder: Path, old: str, new: str) -> None:
    text = dockerfile(folder)
    assert text.count(old) == 1, old
    (folder / "Dockerfile").write_text(text.replace(old, new), encoding="utf-8")


def problems(folder: Path) -> list[str]:
    return supply.pin_problems(folder, supply.read_lock("invoke-atomic", REPO), row())


# --- the trust row and the lock ---------------------------------------------------------------------------------------

def test_the_trust_row_is_kind_none_with_its_hosts_second_sources_and_cooldown():
    found = row()
    assert (found.kind, found.identity, found.key_file, found.file_sha256) == ("none", "", "", "")
    assert found.hosts == ("github.com", "devopsgallerystorage.blob.core.windows.net", "raw.githubusercontent.com",
                           "snapshot.ubuntu.com")
    assert found.cooldown_days == 7
    sources = " ".join(found.second_source)
    for named in ("hashes.sha256", "PowerShell Gallery's package hash", "Packages index of snapshot.ubuntu.com"):
        assert named in sources, named
    assert supply.locked_folders(REPO)["invoke-atomic"] == "invoke-atomic"


def test_the_lock_agrees_with_its_pins():
    entry = supply.read_lock("invoke-atomic", REPO)
    assert (entry["tool"], entry["folder"], entry["version"], entry["tier"]) == ("invoke-atomic", "invoke-atomic", "2.3.0", "repo")
    assert entry["signer"] == {"identity": "", "kind": "none"} and entry["signature"] == ""
    assert problems(FOLDER) == []


def test_the_lock_pins_powershell_the_module_the_technique_file_and_the_ssh_packages():
    names = [a["name"] for a in supply.read_lock("invoke-atomic", REPO)["artifacts"]]
    # powershell-yaml left with the owner's answer of 2026-12-22: the image holds no YAML parser.
    assert names[:4] == ["powershell-7.7.1-linux-x64.tar.gz", "invoke-atomicredteam.2.3.0.nupkg", "T1082.yaml", "T1087.001.yaml"]
    debs = names[4:]
    assert len(debs) == 11 and all(n.endswith(("_amd64.deb", "_all.deb")) for n in debs)
    assert any(n.startswith("openssh-client_") for n in debs)


# --- the pin check for kind none (supply._checked_adds) ---------------------------------------------------------------

def test_an_add_whose_hash_is_not_the_locks_is_refused(tmp_path):
    folder = copy(tmp_path)
    first = supply.read_lock("invoke-atomic", REPO)["artifacts"][0]["sha256"]
    rewrite(folder, f"--checksum=sha256:{first}", "--checksum=sha256:" + "0" * 64)
    found = problems(folder)
    assert any("with a SHA-256 no artifact" in p for p in found), found
    assert any("powershell-7.7.1-linux-x64.tar.gz is fetched by 0 ADD lines" in p for p in found), found


def test_an_add_with_no_checksum_is_refused(tmp_path):
    folder = copy(tmp_path)
    first = supply.read_lock("invoke-atomic", REPO)["artifacts"][0]["sha256"]
    rewrite(folder, f"ADD --checksum=sha256:{first} ", "ADD ")
    assert any("an ADD that is not one HTTPS file with --checksum=sha256" in p for p in problems(folder))


def test_an_add_from_the_build_context_is_refused(tmp_path):
    folder = copy(tmp_path)
    rewrite(folder, "COPY --chmod=0555 run.ps1 allowlist.yaml", "ADD run.ps1 allowlist.yaml")
    assert any("an ADD that is not one HTTPS file" in p for p in problems(folder))


def test_an_artifact_that_no_add_fetches_is_refused(tmp_path):
    folder = copy(tmp_path)
    yaml_artifact = supply.read_lock("invoke-atomic", REPO)["artifacts"][2]
    line = f"ADD --checksum=sha256:{yaml_artifact['sha256']} {yaml_artifact['url']} /opt/atomics/T1082/T1082.yaml\n"
    rewrite(folder, line, "")
    assert any("T1082.yaml is fetched by 0 ADD lines" in p for p in problems(folder))


def test_an_artifact_fetched_twice_is_refused(tmp_path):
    folder = copy(tmp_path)
    yaml_artifact = supply.read_lock("invoke-atomic", REPO)["artifacts"][2]
    line = f"ADD --checksum=sha256:{yaml_artifact['sha256']} {yaml_artifact['url']} /opt/atomics/T1082/T1082.yaml\n"
    rewrite(folder, line, line + line.replace("/opt/atomics/T1082/T1082.yaml", "/tmp/again.yaml"))
    assert any("T1082.yaml is fetched by 2 ADD lines" in p for p in problems(folder))


@pytest.mark.parametrize("run", ['RUN ["/bin/sh", "-c", "curl -o /tmp/x https://example.invalid/x"]',
                                 "RUN apt-get install -y wget",
                                 'RUN ["/bin/sh", "-c", "echo https://example.invalid"]'])
def test_a_run_that_fetches_is_refused(tmp_path, run):
    folder = copy(tmp_path)
    rewrite(folder, "USER 65534:65534", f"{run}\nUSER 65534:65534")
    assert any("fetches during the build" in p for p in problems(folder))


def test_a_base_not_pinned_by_digest_is_refused(tmp_path):
    folder = copy(tmp_path)
    rewrite(folder, "FROM ubuntu:noble@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS unpack",
            "FROM ubuntu:noble AS unpack")
    assert any("base ubuntu:noble is not pinned by digest" in p for p in problems(folder))


def test_a_lock_address_off_the_rows_hosts_is_refused(tmp_path):
    entry = supply.read_lock("invoke-atomic", REPO)
    entry["artifacts"][1]["url"] = "https://example.invalid/packages/invoke-atomicredteam.2.3.0.nupkg"
    found = supply.pin_problems(FOLDER, entry, row())
    assert any("example.invalid is not one of the hosts" in p for p in found), found


# --- the Dockerfile ----------------------------------------------------------------------------------------------------

def test_the_image_runs_as_nobody_with_telemetry_off_and_the_entry_point_exec_form():
    text = dockerfile(FOLDER)
    users = [line for line in text.splitlines() if line.startswith("USER ")]
    assert users == ["USER 65534:65534"]
    assert text.rstrip("\n").splitlines()[-1] == ('ENTRYPOINT ["/opt/microsoft/powershell/7/pwsh", "-NoLogo", "-NoProfile", '
                                                  '"-NonInteractive", "-File", "/opt/knight/run.ps1"]')
    for named in ("POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off", "DOTNET_CLI_TELEMETRY_OPTOUT=1"):
        assert named in text, named


def test_every_run_line_refuses_an_architecture_other_than_amd64_before_it_installs():
    runs = [line for line in dockerfile(FOLDER).splitlines() if line.startswith("RUN ") and "dpkg" in line]
    assert len(runs) == 2
    for line in runs:
        assert line.index("= amd64 ||") < line.index("&&"), line


def test_the_install_scripts_that_fetch_are_removed_from_the_module():
    text = dockerfile(FOLDER)
    for named in ("install-atomicredteam.ps1", "install-atomicsfolder.ps1", "/docker", "/kubernetes", "/sandbox"):
        assert named in text, named


PACKAGE_MODULE = "/opt/microsoft/powershell/7/Modules/Microsoft.PowerShell.PSResourceGet"


@pytest.mark.parametrize("folder", ["containers/invoke-atomic", "lab/emulate-host"])
def test_the_unpack_step_removes_powershells_unused_package_module(folder):
    # PowerShell 7.7.1 bundles it with System.Text.Json and Microsoft.Bcl.Cryptography 10.0.14, which have known flaws.
    # `rm -r` with no -f stops the build when the module is not where it was, so a later release cannot keep it unseen.
    text = dockerfile(REPO / folder)
    unpack, final = text.split("\nFROM mcr.microsoft.com/dotnet/runtime-deps:", 1)
    [run] = [line for line in unpack.splitlines() if line.startswith("RUN ")]
    assert run.endswith(f' && rm -r {PACKAGE_MODULE}"]')
    assert run.index("tar --no-same-owner -xzf") < run.index("rm -r ")
    # The final image takes PowerShell from that step alone.
    assert "COPY --from=unpack /opt/microsoft/powershell/7 /opt/microsoft/powershell/7" in final.splitlines()


def test_the_unused_package_module_is_named_absent_by_the_self_test():
    text = _selftest_code()
    listing = "$Packages = @(Get-ChildItem -LiteralPath /opt, /usr -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'PSResourceGet' })"
    check = "Test-That 'the image holds no PSResourceGet module' ($Packages.Count -eq 0)"
    assert text.count(listing) == 1 and text.count(check) == 1
    assert text.index(listing) < text.index(check) < text.index("if ($Failed.Count -gt 0)")


def test_the_folder_holds_no_key():
    assert (FOLDER / "Dockerfile").is_file()
    for path in FOLDER.rglob("*"):
        assert not re.search(r"(^id_|\.key$|\.pem$|\.p12$|\.pfx$)", path.name), path
        if path.is_file():
            assert b"PRIVATE KEY" not in path.read_bytes(), path


# --- the allowlist and the technique file -------------------------------------------------------------------------------

# The allowlist grows to the actor lab-discovery's reviewed tests.
# Of its six unbuilt steps, only T1087.001 f8aab3dd and T1018 6fc814cb have a linux test at the image's pinned Atomic
# commit that keeps all four promises; the other four steps stay unknown, since the promises are not loosened. T1018's
# test searches from / with inputs run.ps1 cannot set, so it reaches any network mount and stays out.
ALLOWLISTED = [("T1082", "cccb070c-df86-4216-a5bc-9fb60c74e27c", "List OS Information"),
               ("T1087.001", "f8aab3dd-5990-4bf8-b8ab-2226c951696f", "Enumerate all accounts (Local)")]
PINNED_COMMIT = "a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6"


def _fixture(technique: str) -> Path:
    return REPO / "tests" / "fixtures" / "invoke-atomic" / f"{technique}.yaml"


def test_the_allowlist_holds_the_actors_reviewed_tests_and_says_why_in_a_comment():
    text = (FOLDER / "allowlist.yaml").read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    assert data == {"format": "knight-atomic-allowlist/1",
                    "tests": [{"technique": t, "guid": g, "name": n} for t, g, n in ALLOWLISTED]}
    comment = " ".join(line.lstrip("# ") for line in text.splitlines() if line.startswith("#"))
    for named in ("lab-discovery", "T1135, T1069, T1049 and T1033 stay unknown", "Its step T1018 stays unknown too"):
        assert named in comment, named


@pytest.mark.parametrize("technique", sorted({t for t, _, _ in ALLOWLISTED}))
def test_each_fixture_is_the_technique_file_the_lock_pins_at_the_pinned_commit(technique):
    [artifact] = [a for a in supply.read_lock("invoke-atomic", REPO)["artifacts"] if a["name"] == f"{technique}.yaml"]
    body = _fixture(technique).read_bytes()
    assert hashlib.sha256(body).hexdigest() == artifact["sha256"] and len(body) == artifact["size"]
    assert artifact["url"] == ("https://raw.githubusercontent.com/redcanaryco/atomic-red-team/"
                               f"{PINNED_COMMIT}/atomics/{technique}/{technique}.yaml")


def test_each_allowlisted_test_fixes_its_cleanup_and_elevation_and_none_has_a_fetch_dependency():
    listed = yaml.safe_load((FOLDER / "allowlist.yaml").read_text(encoding="utf-8"))["tests"]
    assert len(listed) == len(ALLOWLISTED)
    for entry in listed:
        technique = yaml.safe_load(_fixture(entry["technique"]).read_text(encoding="utf-8"))
        assert technique["attack_technique"] == entry["technique"]
        [test] = [t for t in technique["atomic_tests"] if t["auto_generated_guid"] == entry["guid"]]
        assert test["name"] == entry["name"]
        assert "linux" in test["supported_platforms"]
        assert not test.get("dependencies") and not test.get("dependency_executor_name")
        assert not test["executor"].get("elevation_required")
        assert test["executor"].get("cleanup_command", "").strip()
        # run.ps1 passes no input argument, so each default holds; every path the test writes to is under /tmp, and
        # its cleanup names that path, so what the test made is what the cleanup removes.
        for name, argument in (test.get("input_arguments") or {}).items():
            if argument["type"] == "path":
                assert str(argument["default"]).startswith("/tmp/"), (entry["guid"], name)
                assert f"#{{{name}}}" in test["executor"]["cleanup_command"], (entry["guid"], name)


def test_the_actor_names_each_allowlisted_test_and_leaves_the_five_without_one_unknown():
    actor = yaml.safe_load((REPO / "actors" / "lab-discovery.yaml").read_text(encoding="utf-8"))
    tests = {step["technique"]: step.get("test") for step in actor["steps"]}
    assert list(tests) == ["T1082", "T1087.001", "T1135", "T1069", "T1018", "T1049", "T1033"]
    assert {t: g for t, g in tests.items() if g} == {t: f"{t}/{g}" for t, g, _ in ALLOWLISTED}
    assert "sub-technique" in (REPO / "actors" / "lab-discovery.yaml").read_text(encoding="utf-8")


# --- the entry point ---------------------------------------------------------------------------------------------------

def script() -> str:
    return (FOLDER / "run.ps1").read_text(encoding="utf-8")


def code() -> str:
    """run.ps1 with its comment lines dropped, so a rule reads what runs."""
    return "\n".join(line for line in script().splitlines() if not line.lstrip().startswith("#"))


@pytest.mark.parametrize("word", ["GetPrereqs", "Invoke-WebRequest", "Invoke-RestMethod", "iwr ", "irm ", "curl",
                                  "wget", "Start-Process", "Start-Job", "-ComputerName", "New-Service",
                                  "Register-ScheduledTask", "Install-Module", "-Interactive"])
def test_the_entry_point_never_fetches_starts_anything_or_uses_winrm(word):
    assert word.lower() not in code().lower()


def test_the_allowlist_is_checked_before_a_session_is_opened():
    text = code()
    assert text.index("test not on the allowlist") < text.index("New-PSSession")








def test_strict_mode_is_off_before_the_modules_load():
    # Found by running the built image (1.2): Invoke-AtomicRedTeam 2.3.0's Public/config.ps1 reads $artConfig before it
    # sets it, so its import ends the script under the strict mode that holds run.ps1's own checks.
    text = code()
    assert text.index("Set-StrictMode -Version 3.0") < text.index("cnotmatch")
    assert text.index("Set-StrictMode -Off") < text.index("Import-Module /opt/knight/Knight-YamlTable.psm1") \
        < text.index("Import-Module /opt/microsoft/powershell/7/Modules/Invoke-AtomicRedTeam")


def test_the_nupkg_metadata_is_removed_by_literal_path():
    # Found by running the built image (1.2): as a wildcard path, [Content_Types].xml stayed in the module folder.
    text = dockerfile(FOLDER)
    assert '-LiteralPath \\"$d/_rels\\", \\"$d/package\\", \\"$d/[Content_Types].xml\\"' in text
    assert "[[]" not in text


def test_refusals_quote_no_argument():
    for line in code().splitlines():
        if "WriteLine(" in line:
            assert "$" not in line.split("WriteLine(", 1)[1].replace("$Why", ""), line


# --- What the image adds and how it refuses ------------------------------------------------------

def _t1082_line() -> str:
    artifact = supply.read_lock("invoke-atomic", REPO)["artifacts"][2]
    return f"ADD --checksum=sha256:{artifact['sha256']} {artifact['url']} /opt/atomics/T1082/T1082.yaml"


@pytest.mark.parametrize("line", ["add https://example.invalid/x /x",
                                  "Add --checksum=sha256:" + "0" * 64 + " https://example.invalid/x /x"])
def test_an_add_in_any_case_is_judged_and_refused(tmp_path, line):
    # A mutant that dropped .upper() in _checked_adds let a lowercase add skip both checks.
    folder = copy(tmp_path)
    rewrite(folder, "USER 65534:65534", f"{line}\nUSER 65534:65534")
    assert any("an ADD that is not one HTTPS file" in p for p in problems(folder))


@pytest.mark.parametrize("change", [lambda line: line.replace("/opt/atomics/T1082/T1082.yaml", "atomics/T1082.yaml"),
                                    lambda line: line + " extra",
                                    lambda line: line.replace("ADD --checksum", "ADD --chmod=0644 --checksum")])
def test_an_add_with_a_relative_destination_a_trailing_word_or_another_flag_is_refused(tmp_path, change):
    folder = copy(tmp_path)
    line = _t1082_line()
    rewrite(folder, line, change(line))
    assert any("an ADD that is not one HTTPS file" in p for p in problems(folder))


def test_a_pinned_hash_at_another_address_is_refused(tmp_path):
    # The address and the hash are one key: the right bytes from an address the lock does not name still fail.
    folder = copy(tmp_path)
    line = _t1082_line()
    rewrite(folder, line, line.replace("raw.githubusercontent.com/redcanaryco", "raw.githubusercontent.com/someone-else"))
    found = problems(folder)
    assert any("with a SHA-256 no artifact" in p for p in found) and any("T1082.yaml is fetched by 0 ADD lines" in p
                                                                         for p in found), found


@pytest.mark.parametrize("run", ['RUN ["/opt/microsoft/powershell/7/pwsh", "-Command", "Install-Module powershell-yaml"]',
                                 'RUN ["/bin/sh", "-c", "git clone git@example.invalid:x/y.git"]',
                                 "RUN --network=default true",
                                 "RUN --network=none --mount=type=cache,target=/x true",
                                 "run --network=none true"])
def test_every_run_must_have_no_network_as_its_one_flag(tmp_path, run):
    # A deny-list of fetch words missed Install-Module, git over ssh and others; a step with no
    # network fetches nothing whatever it names.
    folder = copy(tmp_path)
    rewrite(folder, "USER 65534:65534", f"{run}\nUSER 65534:65534")
    assert any("a RUN without --network=none as its one flag" in p for p in problems(folder))


def test_a_here_document_in_a_sealed_run_is_still_refused(tmp_path):
    folder = copy(tmp_path)
    rewrite(folder, "USER 65534:65534", "RUN --network=none <<EOF\ntrue\nEOF\nUSER 65534:65534")
    assert any("here-document" in p for p in problems(folder))


@pytest.mark.parametrize("directive", ["# syntax=docker/dockerfile:1", "# escape=`", "#check=skip=all"])
def test_a_parser_directive_is_refused(tmp_path, directive):
    # Syntax pulls a frontend image by its own name, escape moves the continuation.
    folder = copy(tmp_path)
    (folder / "Dockerfile").write_text(directive + "\n" + dockerfile(folder), encoding="utf-8")
    assert any("a parser directive" in p for p in problems(folder))


def test_a_continued_line_is_refused(tmp_path):
    # Docker drops a comment inside a continued instruction and runs the next line with it;
    # the check would read that next line as an instruction of its own.
    folder = copy(tmp_path)
    rewrite(folder, "USER 65534:65534", "RUN --network=none true \\\n# a comment\n&& true\nUSER 65534:65534")
    assert any("a continued line" in p for p in problems(folder))


def test_every_run_line_in_the_folder_is_sealed():
    runs = [line for line in dockerfile(FOLDER).splitlines() if line.upper().startswith("RUN")]
    assert len(runs) == 4 and all(line.startswith("RUN --network=none [") for line in runs)


def test_the_architecture_refusal_ends_the_step():
    for line in [line for line in dockerfile(FOLDER).splitlines() if line.startswith("RUN ") and "dpkg" in line]:
        assert "|| { echo 'invoke-atomic builds for linux/amd64 only' >&2; exit 1; }" in line, line


def test_the_powershell_tree_is_unpacked_with_no_owner_and_no_group_write():
    text = dockerfile(FOLDER)
    assert "tar --no-same-owner -xzf" in text and "chmod -R go-w /opt/microsoft/powershell/7" in text


def test_the_install_scripts_are_removed_by_the_remove_item_of_the_module_step():
    [step] = [line for line in dockerfile(FOLDER).splitlines() if line.startswith("RUN ") and "Remove-Item" in line]
    for named in ("install-atomicredteam.ps1", "install-atomicsfolder.ps1", "/docker", "/kubernetes", "/sandbox"):
        assert named in step, named


@pytest.mark.parametrize("word", ["Invoke-Command", "Enter-PSSession", "Net.WebClient", "HttpClient", "Invoke-Expression",
                                  "Start-ThreadJob", "Save-Module", "Install-PSResource"])
def test_the_entry_point_names_no_other_remoting_or_fetch(word):
    assert word.lower() not in code().lower()


def test_one_session_and_both_calls_run_the_one_allowlisted_guid():
    text = code()
    assert text.count("New-PSSession") == 1
    assert text.count("Invoke-AtomicTest") == 2 and text.count("-TestGuids $TestGuid") == 2
    assert text.count("-ErrorAction Stop") == 2


def test_the_cleanup_is_its_own_try_after_the_tests_catch_and_sets_six():
    assert re.search(r"\$Code = 5\s*\}\s*try \{\s*Invoke-AtomicTest[^\n]*-Cleanup", code())
    assert re.search(r"the cleanup failed'\)\s*\$Code = 6", code())


def test_a_cleanup_that_fails_or_hangs_on_the_host_sets_six():
    # The module raises nothing for a cleanup command that exits non-zero or that it stops
    # at its time limit, and drops the reply, so such a call ended as done with no word. Failed before.
    text = code()
    watch = text.index("$Cleanups = [System.Collections.Generic.List[object]]::new()\n    Watch-KnightCleanup (Get-Module Invoke-AtomicRedTeam) $Cleanups\n")
    assert text.index("Import-Module /opt/knight/Knight-ExecutionLogger.psm1") < watch < text.index("New-PSSession")
    judged = re.search(r"the cleanup failed'\)\s*\$Code = 6\s*\}\s*try \{\s*\$Clean = Get-KnightCleanupOutcome \$Cleanups\s*\} catch \{\s*\$Clean = 6\s*\}\s*"
                       r"if \(\$Code -ne 6 -and \$Clean -ne 0\) \{\s*\$Err\.WriteLine\('([^'$]*)'\)\s*\$Code = 6\s*\}\s*if \(Test-Path", text)
    assert judged and judged.group(1) == "invoke-atomic: the cleanup did not run, exited non-zero or ran past its time limit"
    assert text.count("$Cleanups") == 3 and text.count("$Clean ") == 3


def test_the_cleanups_reply_is_taken_from_the_modules_own_hook_and_judged_whole():
    body = "\n".join(line for line in LOGGER.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("#"))
    # The hook runs inside the module, right after the reply is set, and reads that one variable of its caller alone.
    assert "function script:Invoke-ARTPostAtomicCleanupHook(" in body and "$script:KnightCleanups.Add((Get-Variable -Name res -Scope 1).Value)" in body
    judge = body.split("function Get-KnightCleanupOutcome", 1)[1].split("\n}\n", 1)[0]
    assert re.findall(r"if \((.*)\) \{ return 6 \}", judge) == [
        "$null -eq $Cleanups -or $Cleanups.Count -ne 1", "$null -eq $Reply -or $Reply -is [array]",
        "$Reply.IsTimeOut -isnot [bool] -or $Reply.IsTimeOut", "(ConvertTo-WholeOrNull $Reply.ExitCode) -ne 0"]
    assert judge.rstrip().endswith("return 0") and judge.count("return 0") == 1
    assert "Get-KnightTestOutcome, Watch-KnightCleanup, Get-KnightCleanupOutcome" in body


def test_the_selftest_runs_a_cleanup_that_works_one_that_exits_1_and_one_that_times_out():
    text = "\n".join(line for line in SELFTEST.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("#"))
    for name in ("a cleanup that works is outcome 0", "a cleanup that exits 1 is outcome 6", "a cleanup past its time limit is outcome 6",
                 "a command past its limit says so", "no cleanup is outcome 6", "a reply that is a list is outcome 6"):
        assert text.count(f"Test-That '{name}'") == 1, name
    # Through the module's own cleanup call, over the one allowlisted test, with the hook run.ps1 sets.
    assert "Watch-KnightCleanup (Get-Module Invoke-AtomicRedTeam) $Cleanups" in text and "-Cleanup -NoExecutionLog" in text


def test_closing_the_session_cannot_replace_the_code():
    finally_block = code()[code().index("} finally {"):]
    assert re.search(r"try \{\s*Remove-PSSession -Session \$Session \*> \$null\s*\} catch \{", finally_block)
    assert finally_block.rstrip().endswith("exit $Code")


def test_the_allowlist_filter_needs_technique_and_guid_and_exactly_one_hit():
    text = code()
    assert "$Hits = @($Listed.tests | Where-Object { $_.technique -ceq $Technique -and $_.guid -ceq $TestGuid })" in text
    assert "if ($Hits.Count -ne 1) { Stop-Refused 'test not on the allowlist' }" in text


SHAPES = {"host name": ["10.0.0.9", "lab-host.example"], "user name": ["knight", "_svc"],
          "technique": ["T1082", "T1003.001"], "test guid": ["cccb070c-df86-4216-a5bc-9fb60c74e27c"],
          "host public key": ["AAAAC3NzaC1lZDI1NTE5AAAAIIfSGdurCfQpbyBd8gMEGw6KBSW4D4Oi7SV130t6w9gu"], "port": ["22", "2222"]}
BAD = ["-oProxyCommand=x", "a b", "x;y", "", "../x", "/a/../b", "\n"]


@pytest.mark.parametrize("what", sorted(SHAPES))
def test_each_shape_is_anchored_and_refuses_an_option_or_a_separator(what):
    # An order check alone survived dropping an anchor or emptying a refusal. Each pattern is read from the
    # script and run here; PowerShell's -cnotmatch is a .NET regex, and these patterns use nothing the two read apart.
    text = code()
    line = next(each for each in text.splitlines() if f"Stop-Refused '{what}'" in each)
    pattern = re.search(r"-cnotmatch ['\"](.+?)['\"](?: -or|\))", line).group(1)
    if "$Name" in pattern:
        name = re.search(r"\$Name = '(.+?)'", text).group(1)
        pattern = pattern.replace("$Name", name)
    # \z, the true end; in .NET, $ also matches before a final line feed.
    assert pattern.startswith("^") and pattern.endswith("\\z") and "$" not in pattern.replace("$Name", ""), pattern
    assert line.rstrip().endswith(f"{{ Stop-Refused '{what}' }}"), line
    for good in SHAPES[what]:
        assert re.fullmatch(pattern.removeprefix("^").removesuffix("\\z"), good), (what, good)
    for bad in BAD:
        refused = re.fullmatch(pattern.removeprefix("^").removesuffix("\\z"), bad) is None
        assert refused, (what, bad)







# --- The logger, the outcome, the true end of each shape ---------------------

LOGGER = FOLDER / "Knight-ExecutionLogger.psm1"
SELFTEST = FOLDER / "selftest.ps1"


def test_the_test_call_names_knights_logger_and_the_cleanup_logs_nothing():
    # The module's default logger runs `ip`, which the image does not hold, so every real run raised.
    text = code()
    assert "-LoggingModule Knight-ExecutionLogger -ExecutionLogPath $ExecutionLogPath" in text
    assert text.count("-LoggingModule") == 1 and "Default-ExecutionLogger" not in text
    cleanup = text[text.index("-Cleanup"):]
    assert cleanup.index("-NoExecutionLog") < cleanup.index("} catch {")


def test_the_logger_looks_up_no_address_and_keeps_no_host_text():
    body = "\n".join(line for line in LOGGER.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("#"))
    for word in ("Get-PreferredIPAddress", "ip -", "ip addr", "hostname", "whoami", "Get-NetIPAddress", "Dns",
                 "$targetHostname", "$targetUser", "$testName", "$testDescription", "$command", "Invoke-", "Start-Process"):
        assert word not in body.split("function Write-ExecutionLog", 1)[1].split("function Get-KnightTestOutcome", 1)[0] \
            .split("$res, $isWindows)", 1)[1], word
    assert "format     = $Format" in body and "exit_code  = $ExitCode" in body
    assert "Export-ModuleMember -Function Start-ExecutionLog, Write-ExecutionLog, Stop-ExecutionLog, Get-KnightTestOutcome" in body




def test_modules_load_by_full_path_from_the_images_own_folder():
    text = code()
    assert text.index("$env:PSModulePath = '/opt/microsoft/powershell/7/Modules'") < text.index("Import-Module")
    imports = [line.strip() for line in text.splitlines() if line.strip().startswith("Import-Module")]
    # Each import's streams go to $null.
    assert imports == ["Import-Module /opt/knight/Knight-YamlTable.psm1 *> $null",
                       "Import-Module /opt/microsoft/powershell/7/Modules/Invoke-AtomicRedTeam/2.3.0/Invoke-AtomicRedTeam.psd1 *> $null",
                       "Import-Module /opt/knight/Knight-ExecutionLogger.psm1 *> $null"]




def test_the_build_runs_the_selftest_as_nobody_with_no_network_after_the_files_are_in_place():
    lines = dockerfile(FOLDER).splitlines()
    copy_at = lines.index("COPY --chmod=0555 run.ps1 allowlist.yaml Knight-ExecutionLogger.psm1 Knight-YamlTable.psm1 selftest.ps1 /opt/knight/")
    assert lines[copy_at + 1] == "COPY --chmod=0555 yaml /opt/knight/yaml/"
    user_at = lines.index("USER 65534:65534")
    run_at = lines.index('RUN --network=none ["/opt/microsoft/powershell/7/pwsh", "-NoLogo", "-NoProfile", '
                         '"-NonInteractive", "-File", "/opt/knight/selftest.ps1"]')
    assert copy_at < user_at < run_at < len(lines) - 1





# --- The log is made before a host is reached; the build keeps no log -----------





def test_the_selftest_removes_every_file_it_wrote_and_checks_before_it_says_ok():
    text = SELFTEST.read_text(encoding="utf-8")
    remove = "Remove-Item -LiteralPath $Dir -Recurse -Force"
    gone = "Test-That 'the self-test leaves no file behind' (-not (Test-Path -LiteralPath $Dir))"
    assert "$Dir = '/tmp/knight-selftest'" in text
    assert text.rindex("Invoke-Run @{") < text.index(remove) < text.index(gone) < text.index("if ($Failed.Count -gt 0)")
    # Every file the test writes is under $Dir: no other path it writes to is named.
    written = re.findall(r"(?:Write-Row|ExecutionLogPath = )\s*['\"]?(\$\w+|/[^'\" ]+)", text)
    assert written and all(w.startswith(("$One", "$NonZero", "$Two", "$Text", "$NoReply", "$Late", "/tmp/knight-selftest/", "/opt/knight/"))
                           for w in written), written


# --- The key on standard input, one trusted host key --------------
# run.ps1 takes no key file, no known hosts file and no log path from its caller: the key comes as one frame on standard
# input and is written owner-only into a folder of its own on the memory-backed /tmp, the only copy, removed in a finally;
# the host key is a typed argument; the session trusts it alone, with one identity, no agent and no forwarding; and the
# execution log is printed on standard output once the cleanup has run. selftest.ps1 runs each case in the image.

def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def test_the_entry_point_takes_five_arguments_and_no_key_or_log_path():
    params = re.search(r"param\((.*?)\n\)", script(), re.S).group(1)
    assert re.findall(r"\$(\w+)\s*(?:,|$)", params, re.M) == ["HostName", "Port", "HostPublic", "Technique", "TestGuid"]
    for gone in ("$KeyFilePath", "$KnownHostsPath", "$UserName"):
        assert gone not in code(), gone


@pytest.mark.parametrize("argument", ["$HostName", "$Port", "$HostPublic", "$Technique", "$TestGuid"])
def test_every_argument_is_held_to_a_fixed_shape_before_anything_is_read(argument):
    text = code()
    check = re.search(rf"if \({re.escape(argument)} -cnotmatch ", text)
    assert check is not None, argument
    assert check.start() < text.index("[Console]::OpenStandardInput()") < text.index("Import-Module ")


def test_the_work_folder_is_made_owner_only_before_the_frame_is_read_and_one_already_there_is_refused():
    text = code()
    exists = "if (Test-Path -LiteralPath $Work) { Stop-Refused 'work folder exists' }"
    made = "[void][System.IO.Directory]::CreateDirectory($Work, [System.IO.UnixFileMode]'UserRead, UserWrite, UserExecute')"
    assert "$Work = '/tmp/knight-atomic'" in text and exists in text and made in text
    assert text.index("Stop-Refused 'test guid'") < text.index(exists) < text.index(made) < text.index("OpenStandardInput")


def test_the_frame_is_read_once_held_to_the_stores_bounds_with_nothing_after_it():
    text = code()
    assert "$FrameMin = 16" in text and "$FrameMax = 4096" in text
    assert "if ($Length -lt $FrameMin -or $Length -gt $FrameMax) { Stop-Refused 'key frame' }" in text
    assert "if ($In.ReadByte() -ne -1) { Stop-Refused 'key frame' }" in text
    assert text.count("OpenStandardInput()") == 1
    assert "if ($User -cnotmatch '^[a-z_][a-z0-9_-]{0,31}\\z' -or $User -ceq 'root') { Stop-Refused 'user name' }" in text
    # The key half is decoded byte by byte: a byte off the base64url alphabet, a length no base64url text
    # has, or leftover bits that are not zero give $null, which is refused.
    assert "if ($null -eq $Decoded) { Stop-Refused 'key frame' }" in text
    for check in ("if ($Count -lt 2 -or $Count % 4 -eq 1) { return $null }", "else { [Array]::Clear($Into); return $null }",
                  "if ($Left -ne 0) { [Array]::Clear($Into); return $null }"):
        assert check in text, check


def test_the_key_file_is_the_only_copy_made_new_and_owner_only_and_removed_with_its_folder_in_every_case():
    text = code()
    assert "$Options.Mode = [System.IO.FileMode]::CreateNew" in text
    assert "$Options.UnixCreateMode = [System.IO.UnixFileMode]'UserRead, UserWrite'" in text
    assert text.count("[System.IO.FileStream]::new($KeyPath, $Options)") == 1
    last = text[text.rindex("} finally {"):]
    assert "[Array]::Clear($Frame)" in last and "[Array]::Clear($Pem)" in last
    assert "Remove-KeyFile $KeyPath" in last and "Remove-Item -LiteralPath $Work -Recurse -Force" in last
    # The key file is overwritten, then deleted, as soon as the session is open or has failed.
    wipe = text[text.index("function Remove-KeyFile"):text.index("$Frame = [byte[]]::new(0)")]
    assert wipe.index("$Wipe.Write($Zeros, 0, $Zeros.Length)") < wipe.index("[System.IO.File]::Delete($Path)")
    opened = text.index("$Session = New-PSSession")
    session_try = text[opened:text.index("$Code = 0\n", opened)]
    assert re.search(r"exit 4\s*\} finally \{.*?Remove-KeyFile \$KeyPath\s*\}\s*$", session_try, re.S), session_try
    # Everything after the folder is made sits inside the try that last finally closes.
    assert text.index("[System.IO.UnixFileMode]'UserRead, UserWrite, UserExecute'") < text.index("$Code = 3\n")
    body = text[text.index("$Code = 3\n"):text.rindex("} finally {")]
    assert body.count("try {") >= 1 and "OpenStandardInput" in body and "New-PSSession" in body


def test_the_session_is_ssh_with_one_trusted_host_key_one_identity_no_agent_and_closed_in_every_case():
    text = code()
    assert "New-PSSession -HostName $HostName -Port ([int]$Port) -UserName $User -KeyFilePath $KeyPath -Options $Ssh" in text
    assert "ssh-ed25519 $HostPublic`n\")" in text and "[$HostName]:$Port" in text
    for option in ("StrictHostKeyChecking = 'yes'", "UserKnownHostsFile = $KnownHosts", "GlobalKnownHostsFile = '/dev/null'",
                   "BatchMode = 'yes'", "IdentitiesOnly = 'yes'", "IdentityAgent = 'none'", "ForwardAgent = 'no'",
                   "ForwardX11 = 'no'", "ClearAllForwardings = 'yes'", "PasswordAuthentication = 'no'",
                   "KbdInteractiveAuthentication = 'no'"):
        assert option in text, option
    cleanup = text.index("-Cleanup")
    session_finally = text[text.index("} finally {", cleanup):]
    assert "Remove-PSSession -Session $Session" in session_finally


def test_standard_output_is_the_log_alone_and_the_key_is_decoded_with_no_string():
    # Every stream of the module's calls and imports goes to $null, so
    # the log printed after the cleanup is the whole of standard output; the key is decoded byte by byte with no string
    # and written through an unbuffered stream. Failed before the fix
    text = code()
    for call in re.findall(r"Invoke-AtomicTest .*?(?:\n(?!\s*-)|$)", text.replace("`\n", " "), re.S):
        assert call.rstrip().endswith("*> $null"), call
    assert text.count("Invoke-AtomicTest ") == 2
    for line in [each for each in text.splitlines() if "Import-Module" in each or "Remove-PSSession" in each]:
        assert line.rstrip().endswith("*> $null"), line
    writes = [each.strip() for each in text.splitlines() if "[Console]::Out" in each or "$Out." in each or "$Out " in each or "Write-Output" in each or "Write-Host" in each]
    assert writes == ["$Out = [Console]::Out", "$Out.Write([System.IO.File]::ReadAllText($ExecutionLogPath))"], writes
    for gone in ("FromBase64String", "GetString($Frame, $Colon + 1", "$Body", "$Padded"):
        assert gone not in text, gone
    assert "$Decoded = ConvertFrom-Base64UrlBytes $Frame ($Colon + 1)" in text and "$Options.BufferSize = 0" in text


# --- The first live run of 2026-12-25. The host's own text stood before the log's row on standard output ------

def test_the_console_is_shut_to_the_host_before_a_session_opens_and_stays_so():
    # PowerShell prints ssh's error stream on the console, and a host's PowerShell server can ask this side's console to write a
    # line; `*> $null` reaches neither. Failed before: the parser refused a test that ran, and a false row could have stood.
    text = code()
    opened = text.index("$Session = New-PSSession")
    took = [text.index("$Out = [Console]::Out\n"), text.index("$Err = [Console]::Error\n")]
    heard = text.index("    [Console]::SetOut($Ear)\n    try {\n        $Session = New-PSSession")
    assert max(took) < text.index("Stop-Refused 'host name'") and text.index("[Console]::SetError([System.IO.TextWriter]::Null)") < heard < opened
    # What ssh says while the session opens is held to 64 KiB, and the last word on it is a console that goes nowhere.
    assert "$Heard = [System.IO.MemoryStream]::new([byte[]]::new(65536))" in text and "$Ear = [System.IO.StreamWriter]::new($Heard, " in text
    after = text[opened:]
    assert re.search(r"exit 4\s*\} finally \{\s*\[Console\]::SetOut\(\[System\.IO\.TextWriter\]::Null\)", after)
    assert after.index("[Console]::SetOut([System.IO.TextWriter]::Null)") < after.index("Invoke-AtomicTest ")
    assert re.findall(r"\[Console\]::\w+", text) == ["[Console]::Out", "[Console]::Error", "[Console]::OpenStandardInput",
                                                     "[Console]::SetError", "[Console]::SetOut", "[Console]::SetOut"]
    # What was heard goes to the one judge and is printed nowhere.
    assert re.findall(r"\$Heard\b.*", text)[1:] == ["$Heard, [System.Text.UTF8Encoding]::new($false))", "$Heard) {"] and text.count("$Ear") == 3


def test_another_host_key_has_an_exit_of_its_own_by_a_whole_line_of_ssh():
    text, body = _norm(code()), LOGGER.read_text(encoding="utf-8")
    assert "if (Test-KnightHostKeyRefused $Heard) { $Err.WriteLine('invoke-atomic: the host did not show the key the signed scope names') exit 8 }" in text
    judge = body.split("function Test-KnightHostKeyRefused", 1)[1].split("\n}\n", 1)[0]
    assert "-ccontains 'Host key verification failed.') { return $true }" in judge and judge.rstrip().endswith("return $false")


def test_the_selftest_runs_the_entry_point_whole_over_a_calm_a_hostile_and_an_unopened_host():
    # Read here and run by the build alone, since no PowerShell runs in the unit tests.
    text = _selftest_code()
    for name in ("a test over a session ends in 0", "its output is the one row and nothing the host printed",
                 "a test that failed on a host that prints a false row is not done (6)", "a false row the host printed is nowhere in the output",
                 "the output is the true row, with the exit code the test had", "a false row is nowhere in the output of a dropped session",
                 "a dropped session leaves no row with an exit code", "a host that shows another key has an exit of its own (8)",
                 "a host that shows another key leaves no output", "a session that does not open for another reason is 4",
                 "a session that does not open leaves no output", "no run over a stand-in leaves a work folder"):
        assert text.count(f"Test-That '{name}'") == 1, name
    # The false row is one Knight's parser takes, or the self-test would show nothing.
    template = re.search(r"^\$Fake = '(.*)' \+ \$Guid \+ '(.*)'$", text, re.M)
    row = template.group(1) + "cccb070c-df86-4216-a5bc-9fb60c74e27c" + template.group(2) + "\n"
    [record] = parse.invoke_atomic_v1(row.encode())
    parse.atomic_check([record], "T1082", "cccb070c-df86-4216-a5bc-9fb60c74e27c")
    assert record["process_id"] == 999999999 and text.count("999999999") == 3


def test_a_test_past_its_time_limit_ends_in_seven_over_five_and_six():
    # Failed before: it ended in 5, "the cleanup worked", while its command could still run on the host.
    text = _norm(code())
    late = "if (Test-Path -LiteralPath \"$ExecutionLogPath.late\") { $Err.WriteLine('invoke-atomic: the test ran past its time limit') $Code = 7 } } finally {"
    assert text.count("$Code = 7") == 1 and late in text and text.index("$Clean -ne 0") < text.index(late)
    body = LOGGER.read_text(encoding="utf-8")
    assert body.count(".late") == 1 and "$res.IsTimeOut -is [bool] -and $res.IsTimeOut" in body
    assert "'a test past its time limit is marked through the module'" in SELFTEST.read_text(encoding="utf-8")


def test_the_cleanup_runs_after_the_test_whatever_the_test_did():
    text = code()
    run = text.index("-ExecutionLogPath $ExecutionLogPath -TimeoutSeconds")
    cleanup = text.index("-Cleanup")
    between = text[run:cleanup]
    assert "} catch {" in between and "$Code = 5" in between
    assert text.index("} finally {", cleanup) > cleanup


def test_the_exit_code_follows_the_logged_outcome():
    text = _norm(code())
    read = "try { $Outcome = Get-KnightTestOutcome $ExecutionLogPath $Technique $TestGuid } catch { $Outcome = 5 }"
    check = "if ($Code -eq 0 -and $Outcome -ne 0) {"
    assert read in text and check in text
    assert text.index("$Code = 5 } " + read) > 0
    assert text.index(read) < text.index(check) < text.index("-Cleanup")


def test_the_log_is_created_new_and_empty_before_anything_reaches_a_host_and_printed_once_the_cleanup_ran():
    text = code()
    create = "[System.IO.File]::Open($ExecutionLogPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write).Dispose()"
    assert "$ExecutionLogPath = \"$Work/execution.jsonl\"" in text and create in text
    assert text.index("Stop-Refused 'test guid'") < text.index(create) < text.index("Set-StrictMode -Off") < text.index("New-PSSession")
    printed = "$Out.Write([System.IO.File]::ReadAllText($ExecutionLogPath))"
    assert text.count(printed) == 1 and text.index("-Cleanup") < text.index(printed) < text.rindex("} finally {")


def test_every_refusal_is_a_fixed_word_in_single_quotes():
    calls = re.findall(r"Stop-Refused (\S)", code())
    assert calls and set(calls) == {"'"}
    writes = [line for line in code().splitlines() if "WriteLine(" in line]
    assert len(writes) == 10 and all("WriteLine('" in line or "refused: $Why" in line for line in writes)


def test_the_selftest_checks_one_row_the_outcome_a_line_feed_on_every_argument_and_every_bad_frame():
    text = SELFTEST.read_text(encoding="utf-8")
    for named in ("'one write leaves exactly one row'", "'exit code 0 is outcome 0'", "'a non-zero exit code is outcome 5'",
                  "'no log is outcome 5'", "'two rows are outcome 5'", "'a non-numeric exit code is outcome 5'",
                  "'the row holds no host text'",
                  "'the clean arguments and a good frame pass every check and stop at the session (4)'",
                  "'the clean run leaves no work folder'", "'a work folder already there is refused (3)'",
                  "'an empty input'", "'a frame shorter than its length'", "'a byte after the frame'",
                  "'a frame with no colon'", "'a user name ssh would not take'", "'a key that is not base64url'",
                  "'a frame shorter than the store takes'"):
        assert named in text, named
    loop = re.search(r"foreach \(\$Key in @\(([^)]*)\)\)", text).group(1)
    params = re.search(r"param\((.*?)\n\)", script(), re.S).group(1)
    assert sorted(re.findall(r"'(\w+)'", loop)) == sorted(re.findall(r"\$(\w+)\s*(?:,|$)", params, re.M))
    assert '"$Value`n"' in text and "exit 1" in text
    # The selftest holds each session option, read from run.ps1 itself.
    for option in ("IdentitiesOnly = 'yes'", "IdentityAgent = 'none'", "ForwardAgent = 'no'", "ClearAllForwardings = 'yes'"):
        assert option in text, option


# The self-test and scripts/check_repo.py each promise that nothing changes the session's
# options once they are set. The two held different lists, and neither saw `$Ssh +=`, `${Ssh}`, Set-Variable or a copy.
# Failed before: check_repo's list left four options out and the self-test counted no use of the name.
def checker_module():
    """scripts/check_repo.py as a module."""
    spec = importlib.util.spec_from_file_location("check_repo_ssh", REPO / "scripts" / "check_repo.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_selftest_and_the_repo_checker_hold_one_list_of_session_options():
    checker = checker_module()
    block = re.search(r"foreach \(\$Option in @\((.*?)\)\) \{", _selftest_code(), re.S).group(1)
    quoted = [a or b for a, b in re.findall(r"\"([^\"]*)\"|'([^']*)'", block)]
    assert quoted == list(checker.SSH_TRUST_OPTIONS) and len(quoted) == 11, quoted
    # run.ps1's own block holds these and no other.
    held = re.search(r"\$Ssh = @\{\n(.*?)\n\s*\}", code(), re.S).group(1)
    assert sorted(p.strip() for line in held.splitlines() for p in line.split(";") if p.strip()) == sorted(quoted)


def test_the_selftest_counts_each_use_of_the_name_ssh_and_each_host_name():
    text = _selftest_code()
    for named in ("'run.ps1 sets no other session option' ($Items.Count -eq 11)",
                  "'run.ps1 names Ssh twice, its block and the session' ($Named -eq 2)",
                  "'run.ps1 passes -HostName once, to its session' ($Hosts -eq 1)"):
        assert named in text, named
    # The two patterns are the checker's own, so one edit cannot pass one and fail the other.
    checker = checker_module()
    for pattern in (checker.SSH_NAME, checker.SSH_WORDS, checker.SSH_HOST_NAME):
        assert f"'{pattern.pattern}'" in text, pattern.pattern
    # As run.ps1 ships it, each count is what the self-test asks for.
    shipped = checker.SSH_WORDS.sub("", code())
    assert len(checker.SSH_NAME.findall(shipped)) == 2 and len(checker.SSH_HOST_NAME.findall(shipped)) == 1


# --- The self-test holds the Atomic folder to its pins ----------
# The image's next build is this folder's, so its self-test hashes every file under
# /opt/atomics against the pin the build fetched it by and holds the folder to the allowlist: a RUN that copies a file
# into the folder, or names its path built from parts, fails the build. Nothing here builds the image; this reads the
# self-test's code and holds its pin table to the Dockerfile's ADD lines and to tool.lock.

def _selftest_code() -> str:
    """selftest.ps1 with its comment lines dropped, so a rule reads what runs."""
    return "\n".join(line for line in SELFTEST.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("#"))


def _atomic_pins(text: str) -> dict[str, str]:
    """The self-test's $AtomicPins table: each path under /opt/atomics and its SHA-256."""
    block = re.search(r"^\$AtomicPins = \[ordered\]@\{\n(.*?)^\}$", text, re.M | re.S)
    assert block, "selftest.ps1 holds no $AtomicPins table"
    pins = re.findall(r"^    '([^'\n]+)' = '([0-9a-f]{64})'$", block.group(1), re.M)
    assert len(pins) == len(block.group(1).splitlines()), "a line of $AtomicPins is out of its form"
    return dict(pins)


def test_the_selftest_holds_every_atomic_file_to_its_pin_and_the_folder_to_the_allowlist():
    text = _selftest_code()
    pins = _atomic_pins(text)
    # The table is the Dockerfile's ADD lines into /opt/atomics, path for path and hash for hash, and each is a lock pin.
    adds = re.findall(r"^ADD --checksum=sha256:([0-9a-f]{64}) \S+ /opt/atomics/(\S+)$", dockerfile(FOLDER), re.M)
    assert adds and pins == {rel: sha for sha, rel in adds}
    locked = {a["sha256"] for a in supply.read_lock("invoke-atomic", REPO)["artifacts"]}
    assert set(pins.values()) <= locked
    # Each allowlisted technique's file is pinned, and each pinned file is an allowlisted technique's.
    listed = yaml.safe_load((FOLDER / "allowlist.yaml").read_text(encoding="utf-8"))["tests"]
    assert {f"{t['technique']}/{t['technique']}.yaml" for t in listed} == set(pins)
    # The checks run: the folder listed whole, each file hashed, the allowlist read, each before the verdict.
    checks = ["Test-That 'the Atomic folder holds the pinned files and no other'",
              "Test-That \"the Atomic file $Rel is its pin\"",
              "Test-That 'each allowlisted technique has its pinned file and each pinned file an allowlisted technique'"]
    verdict = text.index("if ($Failed.Count -gt 0)")
    assert all(text.index(c) < verdict for c in checks)
    assert "Get-ChildItem -LiteralPath /opt/atomics -Recurse -Force -File" in text
    assert "(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $AtomicPins[$Rel]" in text
    assert "ConvertFrom-Yaml (Get-Content -Raw -LiteralPath /opt/knight/allowlist.yaml)" in text


# --- A linked folder hides its files from a listing of files ----------------
# Get-ChildItem -Recurse shows a link to a folder and does not go into it, and -File leaves the link out, so files under a
# linked folder were never listed. The self-test now lists every entry and fails on a link, the Atomic folder's own
# included, or on an entry that is neither a pinned file nor a folder on the way to one. A mounted run of the self-test
# is owed before the build is relied on.

def test_the_selftest_fails_on_a_link_or_any_entry_that_is_no_pinned_file_or_its_folder():
    text = _selftest_code()
    verdict = text.index("if ($Failed.Count -gt 0)")
    checks = ["Test-That 'the Atomic folder is no link' ",
              "Test-That 'the Atomic folder holds no link and no entry but the pinned files and the folders on the way to them' "]
    assert all(c in text and text.index(c) < verdict for c in checks)
    # Every entry, links included and not followed: no -File, no -FollowSymlink, and LinkType read on each.
    assert "$Entries = @(Get-ChildItem -LiteralPath /opt/atomics -Recurse -Force)" in text
    assert "-FollowSymlink" not in text
    assert "(Get-Item -LiteralPath /opt/atomics -Force).LinkType" in text
    assert "$_.LinkType -or" in text
    # Names compare by their exact bytes: the pinned paths and the folders on the way are held in ordinal sets.
    assert text.count("[System.StringComparer]::Ordinal") >= 2


def test_no_test_runs_unless_the_script_holds_one_open_session():
    """Handed no session, Invoke-AtomicTest runs the test where it is called, in Knight's own container, and the call would
    end as done on the host. Failed before: the script went on with whatever New-PSSession gave back. Read here and never
    run: no PowerShell runs in the unit tests."""
    text = code()
    opened = text.index("$Session = New-PSSession")
    held = re.search(r"\n\s*if \(-not \(Test-KnightSession \$Session\)\) \{ throw 'no open session' \}\s*\} catch \{\s*if \(Test-KnightHostKeyRefused \$Heard\) \{[^}]*exit 8\s*\}[^}]*exit 4\s*\} finally", text[opened:])
    assert held and text.count("Test-KnightSession") == 1
    assert opened + held.end() < text.index("Invoke-AtomicTest $Technique")
    logger = "\n".join(line for line in LOGGER.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("#"))
    body = logger.split("function Test-KnightSession($Session) {", 1)[1].split("\n}", 1)[0]
    assert "if ($Session -isnot [System.Management.Automation.Runspaces.PSSession]) { return $false }" in body
    assert "return [string]$Session.State -ceq 'Opened'" in body and body.count("return") == 2
    assert re.search(r"^Export-ModuleMember .*\bTest-KnightSession, Test-KnightHostKeyRefused$", logger, re.M)
    checks = _selftest_code()
    for name in ("no session is not an open session", "text is not an open session", "an object that only says it is open is not a session"):
        assert checks.count(f"Test-That '{name}'") == 1, name
