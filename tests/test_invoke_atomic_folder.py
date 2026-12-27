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
import re
import shutil
from pathlib import Path

import pytest
import yaml

from knight import supply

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


def test_the_lock_pins_powershell_both_modules_the_technique_file_and_the_ssh_packages():
    names = [a["name"] for a in supply.read_lock("invoke-atomic", REPO)["artifacts"]]
    assert names[:4] == ["powershell-7.7.0-linux-x64.tar.gz", "invoke-atomicredteam.2.3.0.nupkg",
                         "powershell-yaml.0.4.12.nupkg", "T1082.yaml"]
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
    assert any("powershell-7.7.0-linux-x64.tar.gz is fetched by 0 ADD lines" in p for p in found), found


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
    yaml_artifact = supply.read_lock("invoke-atomic", REPO)["artifacts"][3]
    line = f"ADD --checksum=sha256:{yaml_artifact['sha256']} {yaml_artifact['url']} /opt/atomics/T1082/T1082.yaml\n"
    rewrite(folder, line, "")
    assert any("T1082.yaml is fetched by 0 ADD lines" in p for p in problems(folder))


def test_an_artifact_fetched_twice_is_refused(tmp_path):
    folder = copy(tmp_path)
    yaml_artifact = supply.read_lock("invoke-atomic", REPO)["artifacts"][3]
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


def test_the_folder_holds_no_key():
    assert (FOLDER / "Dockerfile").is_file()
    for path in FOLDER.rglob("*"):
        assert not re.search(r"(^id_|\.key$|\.pem$|\.p12$|\.pfx$)", path.name), path
        if path.is_file():
            assert b"PRIVATE KEY" not in path.read_bytes(), path


# --- the allowlist and the technique file -------------------------------------------------------------------------------

def test_the_allowlist_holds_one_test_and_says_why_in_a_comment():
    text = (FOLDER / "allowlist.yaml").read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    assert data == {"format": "knight-atomic-allowlist/1",
                    "tests": [{"technique": "T1082", "guid": "cccb070c-df86-4216-a5bc-9fb60c74e27c",
                               "name": "List OS Information"}]}
    comment = " ".join(line.lstrip("# ") for line in text.splitlines() if line.startswith("#"))
    for named in ("List OS Information", "the one baked test until the first adversary profile's actor is chosen", "before it opens a session"):
        assert named in comment, named


def test_the_fixture_is_the_technique_file_the_lock_pins():
    [artifact] = [a for a in supply.read_lock("invoke-atomic", REPO)["artifacts"] if a["name"] == "T1082.yaml"]
    assert hashlib.sha256(FIXTURE.read_bytes()).hexdigest() == artifact["sha256"]
    assert artifact["url"].startswith("https://raw.githubusercontent.com/redcanaryco/atomic-red-team/"
                                      "a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6/")


def test_every_allowlisted_test_runs_on_linux_with_no_elevation_no_dependencies_and_a_cleanup():
    listed = yaml.safe_load((FOLDER / "allowlist.yaml").read_text(encoding="utf-8"))["tests"]
    technique = yaml.safe_load(FIXTURE.read_text(encoding="utf-8"))
    tests = {t["auto_generated_guid"]: t for t in technique["atomic_tests"]}
    for entry in listed:
        assert technique["attack_technique"] == entry["technique"]
        test = tests[entry["guid"]]
        assert test["name"] == entry["name"]
        assert "linux" in test["supported_platforms"]
        assert not test.get("dependencies") and not test.get("dependency_executor_name")
        assert not test["executor"].get("elevation_required")
        assert test["executor"].get("cleanup_command")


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


def test_the_session_is_ssh_with_a_known_host_key_and_closed_in_every_case():
    text = code()
    assert "New-PSSession -HostName $HostName -UserName $UserName -KeyFilePath $KeyFilePath -Options $Ssh" in text
    assert "StrictHostKeyChecking = 'yes'" in text and "BatchMode = 'yes'" in text
    finally_block = text[text.index("} finally {"):]
    assert "Remove-PSSession -Session $Session" in finally_block


def test_the_cleanup_runs_after_the_test_whatever_the_test_did():
    text = code()
    run = text.index("-ExecutionLogPath $ExecutionLogPath")
    cleanup = text.index("-Cleanup")
    # The cleanup is its own try after the test's try and catch, inside the try whose finally closes the session.
    between = text[run:cleanup]
    assert "} catch {" in between and "$Code = 5" in between
    assert text.index("} finally {") > cleanup


@pytest.mark.parametrize("argument", ["$HostName", "$UserName", "$Technique", "$TestGuid"])
def test_every_argument_is_held_to_a_fixed_shape_before_anything_is_read(argument):
    text = code()
    check = re.search(rf"if \({re.escape(argument)} -cnotmatch ", text)
    assert check is not None, argument
    assert check.start() < text.index("Import-Module ")


def test_strict_mode_is_off_before_the_modules_load():
    # Found by running the built image (1.2): Invoke-AtomicRedTeam 2.3.0's Public/config.ps1 reads $artConfig before it
    # sets it, so its import ends the script under the strict mode that holds run.ps1's own checks.
    text = code()
    assert text.index("Set-StrictMode -Version 3.0") < text.index("cnotmatch")
    assert text.index("Set-StrictMode -Off") < text.index("Import-Module /opt/microsoft/powershell/7/Modules/powershell-yaml") \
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
    artifact = supply.read_lock("invoke-atomic", REPO)["artifacts"][3]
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


def test_closing_the_session_cannot_replace_the_code():
    finally_block = code()[code().index("} finally {"):]
    assert re.search(r"try \{\s*Remove-PSSession -Session \$Session\s*\} catch \{", finally_block)
    assert finally_block.rstrip().endswith("exit $Code")


def test_the_allowlist_filter_needs_technique_and_guid_and_exactly_one_hit():
    text = code()
    assert "$Hits = @($Listed.tests | Where-Object { $_.technique -ceq $Technique -and $_.guid -ceq $TestGuid })" in text
    assert "if ($Hits.Count -ne 1) { Stop-Refused 'test not on the allowlist' }" in text


SHAPES = {"host name": ["10.0.0.9", "lab-host.example"], "user name": ["knight", "_svc"],
          "technique": ["T1082", "T1003.001"], "test guid": ["cccb070c-df86-4216-a5bc-9fb60c74e27c"],
          "path": ["/run/knight/key"]}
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
        refused = re.fullmatch(pattern.removeprefix("^").removesuffix("\\z"), bad) is None or (what == "path" and ".." in bad)
        assert refused, (what, bad)


def test_the_three_paths_are_each_checked():
    assert "foreach ($Path in @($KeyFilePath, $KnownHostsPath, $ExecutionLogPath))" in code()


def test_every_refusal_is_a_fixed_word_in_single_quotes():
    calls = re.findall(r"Stop-Refused (\S)", code())
    assert calls and set(calls) == {"'"}
    writes = [line for line in code().splitlines() if "WriteLine(" in line]
    assert len(writes) == 6 and all("WriteLine('" in line or "refused: $Why" in line for line in writes)



# --- The logger, the outcome, the true end of each shape ---------------------

LOGGER = FOLDER / "Knight-ExecutionLogger.psm1"
SELFTEST = FOLDER / "selftest.ps1"


def test_the_test_call_names_knights_logger_and_the_cleanup_logs_nothing():
    # Finding 1: the module's default logger runs `ip`, which the image does not hold, so every real run raised.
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


def test_the_exit_code_follows_the_logged_outcome():
    # The outcome read sits in a try of its own inside the try whose finally closes the session, so a read that raised
    # would still leave the cleanup to run.
    text = code()
    read = "try {\n        $Outcome = Get-KnightTestOutcome $ExecutionLogPath $Technique $TestGuid\n    } catch {\n        $Outcome = 5\n    }"
    check = "if ($Code -eq 0 -and $Outcome -ne 0) {"
    assert read in text and check in text
    assert text.index("$Code = 5\n    }\n    " + read) > 0
    assert text.index(read) < text.index(check) < text.index("-Cleanup")


def test_modules_load_by_full_path_from_the_images_own_folder():
    text = code()
    assert text.index("$env:PSModulePath = '/opt/microsoft/powershell/7/Modules'") < text.index("Import-Module")
    imports = [line.strip() for line in text.splitlines() if line.strip().startswith("Import-Module")]
    assert imports == ["Import-Module /opt/microsoft/powershell/7/Modules/powershell-yaml/0.4.12/powershell-yaml.psd1",
                       "Import-Module /opt/microsoft/powershell/7/Modules/Invoke-AtomicRedTeam/2.3.0/Invoke-AtomicRedTeam.psd1",
                       "Import-Module /opt/knight/Knight-ExecutionLogger.psm1"]


def test_an_existing_log_path_is_refused_before_anything_is_read():
    text = code()
    assert "if (Test-Path -LiteralPath $ExecutionLogPath) { Stop-Refused 'log path exists' }" in text
    assert text.index("Stop-Refused 'log path exists'") < text.index("Set-StrictMode -Off")


def test_the_build_runs_the_selftest_as_nobody_with_no_network_after_the_files_are_in_place():
    lines = dockerfile(FOLDER).splitlines()
    copy_at = lines.index("COPY --chmod=0555 run.ps1 allowlist.yaml Knight-ExecutionLogger.psm1 selftest.ps1 /opt/knight/")
    user_at = lines.index("USER 65534:65534")
    run_at = lines.index('RUN --network=none ["/opt/microsoft/powershell/7/pwsh", "-NoLogo", "-NoProfile", '
                         '"-NonInteractive", "-File", "/opt/knight/selftest.ps1"]')
    assert copy_at < user_at < run_at < len(lines) - 1


def test_the_selftest_checks_one_row_the_outcome_and_a_line_feed_on_every_argument():
    text = SELFTEST.read_text(encoding="utf-8")
    for named in ("'one write leaves exactly one row'", "'exit code 0 is outcome 0'", "'a non-zero exit code is outcome 5'",
                  "'no log is outcome 5'", "'two rows are outcome 5'", "'a non-numeric exit code is outcome 5'",
                  "'the row holds no host text'", "'the clean arguments pass every check and stop at the session (4)'",
                  "'an execution log path that exists is refused (3)'"):
        assert named in text, named
    loop = re.search(r"foreach \(\$Key in @\(([^)]*)\)\)", text).group(1)
    params = re.search(r"param\((.*?)\n\)", script(), re.S).group(1)
    assert sorted(re.findall(r"'(\w+)'", loop)) == sorted(re.findall(r"\$(\w+)\s*(?:,|$)", params, re.M))
    assert '"$Value`n"' in text and "exit 1" in text



# --- The log is made before a host is reached; the build keeps no log -----------

def test_the_log_is_created_new_and_empty_before_anything_reaches_a_host():
    text = code()
    create = "[System.IO.File]::Open($ExecutionLogPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write).Dispose()"
    assert create in text
    refused = "} catch {\n    Stop-Refused 'log path cannot be created'\n}"
    assert text.index(create) < text.index(refused)
    # After every shape, after the exists check, before the modules load and long before the session.
    assert text.index("Stop-Refused 'test guid'") < text.index("Stop-Refused 'log path exists'") < text.index(create)
    assert text.index(refused) < text.index("Set-StrictMode -Off") < text.index("New-PSSession")


def test_the_selftest_checks_the_log_paths_that_cannot_be_written():
    text = SELFTEST.read_text(encoding="utf-8")
    for named in ("'a log path in a missing folder is refused (3)'",
                  "'a log path in a folder this user cannot write is refused (3)'",
                  "'a refused log path is not created'", "'the clean run made its log new and empty at the check'"):
        assert named in text, named


def test_the_selftest_removes_every_file_it_wrote_and_checks_before_it_says_ok():
    text = SELFTEST.read_text(encoding="utf-8")
    remove = "Remove-Item -LiteralPath $Dir -Recurse -Force"
    gone = "Test-That 'the self-test leaves no file behind' (-not (Test-Path -LiteralPath $Dir))"
    assert "$Dir = '/tmp/knight-selftest'" in text
    assert text.rindex("Invoke-Run @{") < text.index(remove) < text.index(gone) < text.index("if ($Failed.Count -gt 0)")
    # Every file the test writes is under $Dir: no other path it writes to is named.
    written = re.findall(r"(?:Write-Row|ExecutionLogPath = )\s*['\"]?(\$\w+|/[^'\" ]+)", text)
    assert written and all(w.startswith(("$One", "$NonZero", "$Two", "$Text", "$NoReply", "/tmp/knight-selftest/", "/opt/knight/"))
                           for w in written), written
