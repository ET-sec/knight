"""The cloud lane's pages: docs/tools/cicd-and-cloud.md says what the lane reports and what a person
does with it, docs/threat-model.md what could go wrong with it, and docs/engineering/known-gaps.md what it does not read. Each statement a program
decides is held to that program here. Each test failed before: the page ended at what the two readers print, the threat model had no
word of the lane, and docs/engineering/known-gaps.md still said that no repository is read.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from knight import findings, parse, tools
from knight.verify import cloud

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "docs" / "tools" / "cicd-and-cloud.md").read_text(encoding="utf-8")
# Each threat of the lane by its kind and its first words: what its control and its status must say, and the tests its last cell names.
THREATS = {
    ("Information disclosure", "The token that reads a client's cloud account gets out"): (
        ("one frame on standard input", "zeroes it", "one host pinned for the provider", "follows no redirect", "never handed to somebody else's program"),
        ("on made up tokens", "no real account has been read", "the key it is sealed under lies beside it"),
        {"tests/test_run_cloud.py": ("test_a_cloud_call_hands_its_rows_token_to_knights_reader_as_one_frame_and_keeps_the_settings",
                                     "test_a_signed_read_of_a_listed_organization_runs_through_the_real_gate_and_an_unsigned_one_opens_no_token"),
         "tests/test_github_repos_client.py": ("test_the_token_and_each_request_and_reply_are_zero_in_time",)}),
    ("Information disclosure", "A client's repositories are named in a report"): (
        ("the parser drops the names", "GitHub's own number", "at a terminal alone"),
        ("report lint refuses a shareable copy whose prose holds one (rule 14)",),
        {"tests/test_findings_cloud_repos.py": ("test_the_command_writes_into_no_file_and_no_other_program",
                                                "test_section_6_says_why_a_person_looks_and_holds_no_number_and_no_hash"),
         "tests/test_cloud_answers.py": ("test_both_readers_print_what_the_key_plants_and_nothing_else_of_githubs_replies",),
         "tests/test_report_lint.py": ("test_lint_refuses_a_repositorys_name_in_the_shareable_copys_prose",)}),
    ("Spoofing", "A call reads an account nobody signed for"): (
        ("`cloud_subjects`", "the administrator's root-owned list", "`internal` mode alone", "listed once"),
        ("nothing yet checks that the credential belongs to the account, or that it reads only",),
        {"policy/gate_cloud_test.rego": ("test_prowler_refused_for_a_subject_the_scope_does_not_list", "test_prowler_refused_for_a_subject_listed_twice",
                                         "test_a_cloud_audit_call_in_letter_mode_fails_closed"),
         "tests/test_run_cloud.py": ("test_an_unlisted_subject_still_reaches_the_gate_and_opens_nothing",)}),
    ("Spoofing", "An answer that leaves something out reads as a clean account"): (
        ("neither good nor bad", "ends the call with nothing kept", "three fresh reads", "a person looks"),
        ("no real account has been read",),
        {"tests/test_cloud_answers.py": ("test_the_parsers_give_each_setting_the_state_the_key_plants",
                                         "test_the_lane_finds_every_planted_weakness_and_no_other_and_the_judge_says_what_the_key_says"),
         "tests/test_verify_cloud_repos.py": ("test_nothing_is_dropped_while_one_of_them_was_not_read",)}),
}


def section(text: str, heading: str) -> str:
    """The part of a page under `heading`, up to the next heading of its level or a higher one."""
    level = heading.index(" ")
    assert text.count(f"\n{heading}\n") == 1, heading
    return re.split(rf"\n#{{1,{level}}} ", text.split(f"\n{heading}\n", 1)[1], maxsplit=1)[0]


def table(text: str) -> list[list[str]]:
    """The rows of the tables in `text`, without the heading rows and the lines under them."""
    rows = [[cell.strip() for cell in line.strip().strip("|").split(" | ")] for line in text.splitlines() if line.startswith("| ")]
    return [row for row in rows if row[0].startswith("`")]


def test_the_page_lists_each_setting_with_its_severity_and_who_settles_it() -> None:
    said = {row[0].strip("`"): row for row in table(section(PAGE, "## What the cloud-audit lane reports"))}
    held = parse.CLOUD_SETTINGS | parse.CLOUD_REPO_SETTINGS
    assert list(said) == list(held) and len(held) == 13
    for setting, row in said.items():
        assert len(row) == 4, setting
        assert re.findall(r"critical|high|medium|low", row[2]) == list(held[setting].severities), setting
        assert row[3] == ("a person looks once" if setting in parse.CLOUD_LOOK_ONCE else "three fresh reads"), setting


def test_the_page_says_what_becomes_of_a_finding_and_where_a_person_looks() -> None:
    said = section(PAGE, "## What the cloud-audit lane reports")
    for words in ("`knight verify`", "three more times", "each of the three", "a person looks once", "a rejection is for good", "`knight findings repositories ENGAGEMENT FINDING_ID`",
                  "at a terminal alone", "`repositories/NUMBER`", "Do not write a repository's name in the notes", "an older set", "The report prints a cloud finding from `knight.report/19` on",
                  "(../../lab/answers/cloud.yaml)", "GitHub's own example replies", "No real organization has been read"):
        assert words in said, words
    assert cloud.CALLS == 3 and "a rejection is for good" in findings.CLOUD_LOOK and findings.CLOUD_OLDER_SET.startswith("an older set")


def test_the_page_says_what_a_token_must_be_able_to_read_for_each_question() -> None:
    said = section(PAGE, "## What the cloud-audit lane reports")
    for words in ("Metadata, read", "Administration, read", "the organization's own Administration, read", "never a right to write", "without it the `settings` read ends with nothing kept",
                  "The `repositories` read goes on without the last two"):
        assert words in said, words


def test_the_status_line_says_what_runs_and_on_what() -> None:
    status = next(line for line in PAGE.splitlines() if line.startswith("Status: "))
    catalog = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]
    tools = {name: row for name, row in catalog.items() if set(row["lanes"]) & {"cicd", "cloud-audit", "cluster-audit"}}
    assert {name for name, row in tools.items() if row["status"] == "current"} == {"github-org", "kubescape"} and tools["prowler"]["status"] == "proposed"
    for words in ("kubescape reads a recorded file of a cluster you own", "no lab job has passed", "`github-org` reads a GitHub organization of your own under a signature for each call", "written and tested without a real account", "Microsoft 365, which the roadmap names, has no profile"):
        assert words in status, words


def test_the_threat_model_holds_the_cloud_lanes_threats_and_each_names_tests_that_exist() -> None:
    rows = section((ROOT / "docs" / "threat-model.md").read_text(encoding="utf-8"), "### 4.5 Lane containers").splitlines()
    for (stride, start), (controls, statuses, tests) in THREATS.items():
        (row,) = [line for line in rows if line.startswith(f"| {stride} | {start}")]
        cells = [cell.strip() for cell in row.strip().strip("|").split(" | ")]
        assert len(cells) == 5, start
        assert [words for words in controls if words not in cells[2]] == [] and [words for words in statuses if words not in cells[3]] == [], start
        assert set(re.findall(r"`(test_\w+)`", cells[4])) == {name for names in tests.values() for name in names}, start
        for path, names in tests.items():
            source = (ROOT / path).read_text(encoding="utf-8")
            assert f"`{path}`" in cells[4], (start, path)
            assert [name for name in names if not re.search(rf"^(def )?{name}\b", source, re.M)] == [], (start, path)


def test_limitations_counts_the_settings_of_both_reads() -> None:
    text = (ROOT / "docs/engineering/known-gaps.md").read_text(encoding="utf-8")
    title = f"| The cloud lane reads {len(parse.CLOUD_SETTINGS)} settings of an organization and {len(parse.CLOUD_REPO_SETTINGS)} of its repositories |"
    (row,) = [line for line in text.splitlines() if line.startswith(title)]
    for words in ("who may pass a rule by", "code owners", "outside collaborators", "webhooks", "deploy keys", "Section 7 says"):
        assert words in row, words
    assert "and no repository |" not in text and "No repository was read:" not in text
    (answered,) = [line for line in text.splitlines() if line.startswith("| No cloud provider has answered yet |")]
    assert "`lab/answers/cloud.yaml`" in answered


# The tools the maintainer said on 2026-12-31 will all be built, each a promise of the roadmap's M6b row by its name.
PROMISED = ("ffuf", "grpcurl", "testssl", "graphql-cop", "schemathesis", "zizmor", "poutine", "Gato-X", "trufflehog", "Trivy", "subfinder", "dnsx", "S3Scanner", "cloud_enum",
            "CloudFox", "ROADtools", "AzureHound", "gcp_scanner", "Prowler", "Cartography", "ScoutSuite", "Pacu", "GraphRunner", "MicroBurst", "Stratus Red Team", "kube-bench",
            "docker-bench-security", "deepce", "CDK", "KubiScan", "Peirates", "sqlmap", "NoSQLMap", "NetExec", "Certipy", "CloudGoat", "iam-vulnerable")


def test_the_roadmap_promises_each_of_the_37_tools_by_name_in_the_row_under_m6() -> None:
    # Failed before: M6's own row held 22 of them, four called optional, and the other 15 stood in no row, or in an older one.
    lines = (ROOT / "docs" / "roadmap.md").read_text(encoding="utf-8").splitlines()
    (at,) = [n for n, line in enumerate(lines) if line.startswith("| M6 |")]
    m6, row = lines[at], lines[at + 1]
    assert row.startswith("| M6b |") and len(PROMISED) == len(set(PROMISED)) == 37 and "37 tools" in row
    for name in PROMISED:
        assert len(re.findall(rf"(?<![\w-]){re.escape(name)}(?![\w-])", row)) == 1, name
        assert name not in m6, name
    for words in ("Supabase and Firebase", "(WinRM)", "(SAML)", "Seven run today"):
        assert words in row, words
    assert sum(tools.catalog().get(name.lower(), {}).get("status") == "current" for name in PROMISED) == 7
    assert not re.search(r"optional|dropped|taken off", row, re.I) and "M6b, the row below" in m6
    assert "Optional tools" not in PAGE and "planned for M6b" in PAGE
    # One promise for each: no other milestone's row names one of them as its own. A profile such as `subfinder.names` is no promise.
    others = "\n".join(line for line in lines if line.startswith("| M") and line != row)
    assert [name for name in PROMISED if re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-]|\.\w)", others)] == []
