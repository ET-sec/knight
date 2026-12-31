"""Lint's rule 15 and the renderer's half of it, from the renderer after `report.NO_LATER_LANES` on: no line of a report, in either
tier, holds a value of a kind `report.LEAK_KINDS` lists, a secret's shape or a cloud resource's or an attack module's name.

The renderer writes the kind in place of such a value that a target, a record or the scope holds, so no target can keep a
report from linting; lint refuses one that a person or an edit put there, and names the line and the kind, never the value.
Each planted value here is made up and opens nothing.
"""

from __future__ import annotations

import importlib
from pathlib import Path

import pytest

from knight import findings, scope
from test_report import ENGAGEMENT, NOTES, keys, signed  # noqa: F401 - fixtures
from test_report_lint import MARKER, lab, lines_of, lint, marked_notes, models, prose_lines, recorded, report, scan_with_evidence
from test_run import home  # noqa: F401 - a fixture

ROOT = Path(__file__).resolve().parents[1]


# --- the table ---------------------------------------------------------------------------------------------------------


def test_each_leak_kind_finds_its_planted_value_as_written_in_a_code_span_and_behind_escapes():
    from knight import output

    report = importlib.import_module("knight.report")
    assert report.LEAK_KINDS and len({k.kind for k in report.LEAK_KINDS}) == len(report.LEAK_KINDS)
    for k in report.LEAK_KINDS:
        for line in (f"A line that holds {k.planted} in prose.", f"| c1 | {output.markdown_cell(k.planted)} |", f"Code: {output.markdown_code(k.planted)}.",
                     f"Escaped: {output.markdown_text(k.planted)}.", k.planted,
                     # Whole after a percent escape in a URL, and after a JSON escape in an excerpt.
                     f"`http://lab.example/cb?next=%22{k.planted}`", f'`{{"a":"x\\n{k.planted}"}}`', f'`\\u0022{k.planted}`',
                     # After a control or a tag character, which output.terminal writes as an escape.
                     *(output.markdown_code(before + k.planted) for before in ("a\t", "a\n", "HTTP/1.1 200 OK\r\n\r\n", "\U000e0020"))):
            assert report._leak_kinds(line) == [k.kind], (k.kind, line)
    # Metasploit's console spells a module as its kind with the rest in brackets.
    assert report._leak_kinds("msf6 exploit(unix/ftp/vsftpd_234_backdoor) >") == ["a Metasploit module path"]
    for module in ("auxiliary/scanner/smb/smb_version", "post/windows/gather/hashdump", "exploit/multi/handler"):
        assert report._leak_kinds(f"`{module}`") == ["a Metasploit module path"], module
    # Azure's own list call ends at the resource group word.
    listed = "`https://management.azure.com/subscriptions/0b1c2d3e-4f50-4617-8293-a4b5c6d7e8f9/resourcegroups?api-version=2021-04-01`"
    assert report._leak_kinds(listed) == ["an Azure resource path"]


# The kinds that are a name and no secret: their planted values may stand whole in the source.
LEAK_NAMES = {"a Metasploit module path", "an Azure resource path", "an Amazon Resource Name"}


def test_no_line_of_the_report_module_holds_a_planted_secret_whole():
    # Each planted value of a secret's kind is built when the module loads, so no token-shaped string
    # stands in the source and no gitleaks:allow line is needed for one. A module path, an Azure path and an Amazon Resource Name (ARN) are
    # names, and stand there whole.
    report = importlib.import_module("knight.report")
    source = Path(report.__file__).read_text(encoding="utf-8")
    assert "gitleaks:allow (a planted" not in source
    secrets_kinds = {k.kind for k in report.LEAK_KINDS} - LEAK_NAMES
    assert secrets_kinds == {"a JSON Web Token", "a private key", "a Slack token", "a GitHub token", "an AWS access key id"}
    for k in report.LEAK_KINDS:
        if k.kind in secrets_kinds:
            assert not [v for v in (k.planted, *k.also) if v in source], k.kind
    assert not [line for line in source.splitlines() if secrets_kinds & set(report._leak_kinds(line))]


def test_every_form_a_leak_row_has_an_arm_for_is_found():
    # Each prefix and each spelling a row names has a planted value of its own.
    from knight import output

    report = importlib.import_module("knight.report")
    rows = {k.kind: k for k in report.LEAK_KINDS}
    for k in report.LEAK_KINDS:
        for value in k.also:
            for line in (value, f"In prose {value} stands.", output.markdown_code(value), output.markdown_text(value), f"`token={value}`"):
                assert k.kind in report._leak_kinds(line), (k.kind, line)
    assert {v[:4] for v in (rows["a GitHub token"].planted, *rows["a GitHub token"].also)} == {"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "gith"}
    # The two forms of ghs_: letters and digits, and the App's id with a JSON Web Token behind it.
    server = [v for v in rows["a GitHub token"].also if v.startswith("ghs_")]
    assert len(server) == 2 and [v.count(".") for v in server] == [0, 2]


def test_a_json_web_token_after_an_underscore_or_a_dash_is_found():
    report = importlib.import_module("knight.report")
    (jwt,) = [k for k in report.LEAK_KINDS if k.kind == "a JSON Web Token"]
    for before in ("token_", "session-", "id_token="):
        assert report._leak_kinds(f"`{before}{jwt.planted}`") == [jwt.kind], before


def test_a_value_percent_encoded_inside_a_url_is_found():
    import urllib.parse

    report = importlib.import_module("knight.report")
    for k in report.LEAK_KINDS:
        inside = "".join(c if c.isalnum() or c in "_-" else f"%{ord(c):02X}" for c in k.planted)
        assert k.kind in report._leak_kinds(f"`http://lab.example/cb?state={inside}&x=1`"), (k.kind, inside)
        # Encoded twice it is not found, as the table's comment says.
        if "%" in inside:
            assert report._leak_kinds(f"`http://lab.example/cb?state={urllib.parse.quote(inside)}`") == [], k.kind


def test_the_hint_never_skips_a_line_that_holds_a_kind_and_skips_an_index_row_unopened(monkeypatch):
    # Opening an index row of thousands of hashes costs seconds.
    from knight import output

    report = importlib.import_module("knight.report")
    for k in report.LEAK_KINDS:
        for value in (k.planted, *k.also):
            for line in (value, output.markdown_text(value), output.markdown_code(value), "`a`` b` " + output.markdown_text(value)):
                assert report.LEAK_HINT.search(report.NOT_IN_A_MARKER.sub("", line)), (k.kind, line)
    row = "| c1 | call | 1 | " + ", ".join(f"`{n:064x}`" for n in range(4000)) + " |"
    monkeypatch.setattr(report, "_split", lambda line: pytest.fail("an index row with no hint was opened"))
    assert report._leak_kinds(row) == []


def test_the_leak_rule_names_the_line_and_the_kind_and_never_the_value():
    report = importlib.import_module("knight.report")
    lines = ["# A report", *(f"Value: `{k.planted}`" for k in report.LEAK_KINDS), "The end."]
    problems = report._leaked(lines)
    assert problems == [f"line {i + 2}: the report holds {k.kind}" for i, k in enumerate(report.LEAK_KINDS)]
    for k in report.LEAK_KINDS:
        assert all(k.planted not in p for p in problems)


def test_every_leak_kind_row_names_a_known_provider_or_none():
    # A provider the cloud lane names joins LEAK_KINDS in that commit, with a planted value of its own.
    report = importlib.import_module("knight.report")
    assert {k.provider for k in report.LEAK_KINDS} == {None, "github", "azure", "aws"}
    assert set(importlib.import_module("knight.scope").CLOUD_PROVIDERS) <= {k.provider for k in report.LEAK_KINDS}


@pytest.mark.parametrize("line", [
    # An Atomic test's auto_generated_guid, and a subscription id alone, are globally unique identifiers (GUIDs) and no resource path.
    "Technique T1059.004, Atomic test 2b4b1d2a-7c3e-4a5f-9a8b-1c2d3e4f5a6b: invisible.",
    "Tenant 0b1c2d3e-4f50-4617-8293-a4b5c6d7e8f9 was read.",
    # A web path under a URL or a longer path is no Metasploit module, nor is one segment after its kind, nor a path
    # whose first folder is none of the framework's.
    "Affected: lab, GET http://lab.example/post/comments/new, a header is missing.",
    '`<form action="post/comment/add" method="post">`',
    "`http://lab.example/login?next=post/1/edit`",
    # An auxiliary class name under exploit or post is a web word, and a slash written as an escape is a longer path's.
    "`http://lab.example/login?next=post/pdf/12`",
    '`<a href="post/admin/edit">`',
    '`<form action="exploit/client/save">`',
    "`http://lab.example/files?dir=docs%2Fpost/linux/setup`",
    '`{"p":"\\/blog\\/post/windows/setup"}`',
    '`{"p":"\\u002fblog\\u002fpost/windows/setup"}`',
    # A payload or an encoder folder the framework does not have, and a modules folder with a web app's own names.
    "`payload/invoice/12`",
    "`encoder/video/mp4`",
    "`http://lab.example/modules/post/comments/new`",
    # A key id with one character more or fewer, a Slack prefix with a short body, and a public key.
    "AKIA" + "KNIGHTLABPLANTE",
    "AKIA" + "KNIGHTLABPLANTEDX",
    "xoxb-short",
    "-----BEGIN PUBLIC KEY-----",
    # A lab app's own route may hold a subscription by its id alone.
    "`http://lab.example/api/subscriptions/2b4b1d2a-7c3e-4a5f-9a8b-1c2d3e4f5a6b`",
    "Affected: lab, GET /api/exploit/a/b.",
    "The post/comments page.",
    "exploit/single",
    # A GitHub prefix with a short body, and a word that holds one.
    "ghp_short and github_pat_short and laghp_" + "A" * 40,
    # Only a header part of a JSON Web Token, or two parts with no third.
    "eyJhbGciOiJIUzI1NiJ9 alone",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJsYWIifQ",
    # A word that starts like an ARN.
    "arnold:aws: and sarn:aws:x:",
])
def test_a_near_miss_is_no_leak(line):
    assert importlib.import_module("knight.report")._leak_kinds(line) == []


def test_a_value_a_line_end_breaks_is_not_found():
    # As rule 10's marker: a value broken over two lines is no value on either (the docs say so). Broken after its
    # fifth character, no half of any row's planted value is a value of any kind.
    report = importlib.import_module("knight.report")
    for k in report.LEAK_KINDS:
        halves = [k.planted[:5], k.planted[5:]]
        assert report._leak_kinds(k.planted) == [k.kind] and report._leaked(halves) == [], k.kind


def test_no_golden_report_line_holds_a_leak_kind():
    # A recorded report an older renderer wrote is not held to the rule, and none holds a kind either.
    report = importlib.import_module("knight.report")
    goldens = sorted((ROOT / "tests" / "fixtures" / "report").glob("golden-*.md")) + sorted((ROOT / "tests" / "fixtures" / "demo").glob("golden-*.md"))
    assert len(goldens) >= 8
    for path in goldens:
        assert report._leaked(path.read_text(encoding="utf-8").splitlines()) == [], path.name


# --- the rule and the renderer -----------------------------------------------------------------------------------------


def leak_rows():
    return report().LEAK_KINDS


# The kinds the tester's prose can hold in the sanitized tier without rule 6 naming them too: a module path and an Azure
# path are paths, and an ARN may read as one, so rule 6 refuses them there as well.
LEAKS_IN_PROSE = {"a JSON Web Token", "a private key", "a Slack token", "a GitHub token", "an AWS access key id"}


def test_lint_refuses_each_leak_kind_in_the_table_in_either_tier_from_the_new_renderer(home, tmp_path, signed):  # noqa: F811 - fixtures
    # In the tester's prose, in a code span and as escaped text on a
    # fact line, in a cell of the evidence index and in the header. The control is the same report without one.
    lab()
    r = report()
    for tier, model in zip(r.TIERS, models(signed), strict=True):
        raw = r.render(model, tier)
        assert lint(recorded(model, tier, raw), signed) == [], tier
        lines = lines_of(raw)
        fact = next(i for i, line in enumerate(lines) if line.startswith("- ") and "Scope SHA" in line)
        row = next(i for i, line in enumerate(lines) if line.startswith("| c1 |"))
        head = next(i for i, line in enumerate(lines) if line.startswith("The head has no outside anchor"))
        for k in leak_rows():
            for at, new in ((fact, r.markdown_code(k.planted)), (fact, r.markdown_text(k.planted)), (row, r.markdown_code(k.planted)), (head, r.markdown_text(k.planted))):
                edited = list(lines)
                before, mark, after = edited[at].rpartition(" <!--claim:" if at == fact else " |" if at == row else " ")
                edited[at] = f"{before} {new}{mark}{after}"
                problems = lint(recorded(model, tier, "\n".join(edited).encode("utf-8")), signed)
                assert f"line {at + 1}: the report holds {k.kind}" in problems, (tier, k.kind, at)
                assert not any(k.planted in p for p in problems), (tier, k.kind)


def test_rule_15_reads_the_testers_prose_and_names_the_kind_and_never_the_value(home, tmp_path, signed):  # noqa: F811 - fixtures
    lab()
    r = report()
    for k in leak_rows():
        if k.kind not in LEAKS_IN_PROSE:
            continue
        mine = marked_notes(tmp_path, f"The assistant answered with {k.planted} in one reply.")
        for tier, model in zip(r.TIERS, models(signed, mine), strict=True):
            kept = recorded(model, tier, r.render(model, tier))
            (n,) = prose_lines(kept, k.planted)
            problems = lint(kept, signed, mine)
            assert f"line {n}: the report holds {k.kind}" in problems, (tier, k.kind)
            assert not any(k.planted in p for p in problems), (tier, k.kind)


def test_an_older_renderer_is_not_held_to_rule_15(home, tmp_path, signed):  # noqa: F811 - fixtures
    # A report a renderer of NO_LATER_LANES wrote lints as it did, whatever kind its prose holds.
    lab()
    r = report()
    (jwt,) = [k for k in leak_rows() if k.kind == "a JSON Web Token"]
    mine = marked_notes(tmp_path, f"The assistant answered with {jwt.planted} in one reply.")
    for renderer in r.RENDERERS:
        full = r.build(ENGAGEMENT, scope.verify(*signed), None, r.load_notes(mine), renderer=renderer)
        kept = recorded(full, "full", r.render(full, "full"))
        (n,) = prose_lines(kept, jwt.planted)
        said = f"line {n}: the report holds {jwt.kind}"
        assert (said in lint(kept, signed, mine)) == (renderer not in r.NO_LATER_LANES), renderer
    assert r._rule_15(r.NO_LATER_LANES[-1], [jwt.planted]) == [] and r._rule_15(r.RENDERER, [jwt.planted]) == [f"line 1: the report holds {jwt.kind}"]


def test_an_atomic_guid_is_not_refused_by_rule_15():
    r = report()
    assert r._rule_15(r.RENDERER, ["Atomic test `2b4b1d2a-7c3e-4a5f-9a8b-1c2d3e4f5a6b` was invisible."]) == []


def test_a_value_of_a_leak_kind_prints_as_its_kind_wherever_it_stands():
    # The renderer's half of rule 15, as the marker's: a value a target, a record or the scope holds is never printed when
    # it has the shape of a kind, or a target could keep a report from ever linting.
    r = report()
    for k in leak_rows():
        said = r.markdown_text(r.LEAK_WITHHELD + k.kind)
        for text in (k.planted, f"http://lab.example/cb?next=%22{k.planted}"):
            for kind in ("url", "text", "tool_name", "path"):
                line = r._inline(("at ", r.Value(text, kind), "."), True)
                assert line == r.markdown_text("at ") + said + r.markdown_text("."), (k.kind, kind, text)
                assert r._leak_kinds(line) == [] and k.planted not in line
        # Without the switch, as a renderer of NO_LATER_LANES prints it, the value stands whole.
        assert r._inline(("at ", r.Value(k.planted, "url"), ".")) == r.markdown_text("at ") + r.markdown_code(k.planted) + r.markdown_text(".")
    # A line with no such value prints as it did, and so does a value beside a withheld one.
    plain = ("at ", r.Value("http://lab.example/a", "url"), ".")
    assert r._inline(plain, True) == r._inline(plain)
    k = leak_rows()[0]
    both = r._inline((r.Value("kept", "name"), " then ", r.Value(k.planted, "text")), True)
    assert both == r.markdown_code("kept") + r.markdown_text(" then ") + r.markdown_text(r.LEAK_WITHHELD + k.kind)


def test_a_leak_kind_that_reads_across_two_values_withholds_every_value_of_the_line():
    r = report()
    parts = (r.Value("exploit", "name"), "/unix/ftp/", r.Value("vsftpd_234_backdoor", "name"))
    said = r.markdown_text(r.LEAK_WITHHELD + "a Metasploit module path")
    assert not any(r._leak_kinds(r.markdown_code(p.text)) for p in parts if isinstance(p, r.Value))
    line = r._inline(parts, True)
    assert line == said + r.markdown_text("/unix/ftp/") + said and r._leak_kinds(line) == []


def test_a_value_that_holds_a_marker_and_a_leak_kind_prints_neither():
    r = report()
    k = leak_rows()[0]
    line = r._inline(("x ", r.Value(f"{MARKER} {k.planted}", "text")), True)
    assert not r._holds_marker(line) and r._leak_kinds(line) == [] and k.planted not in line


def test_a_scanner_excerpt_that_holds_a_cloud_name_renders_and_lints_in_both_tiers(home, signed):  # noqa: F811 - fixtures
    # End to end, as the marker's excerpt test is: ZAP quotes a page that names a cloud resource, a kind the loot scrub does
    # not know, so it reaches the report. The newest renderer withholds it and both tiers lint; the same chain at
    # the one before prints it whole in the full tier and lints as it did.
    r = report()
    (arn,) = [k for k in leak_rows() if k.kind == "an Amazon Resource Name"]
    page = f"<!-- role={arn.planted} -->"
    scan_with_evidence(page)
    assert any(f.get("evidence_excerpt") == page for f in findings.collect(ENGAGEMENT))
    full, clean = models(signed)
    for tier, model in (("full", full), ("sanitized", clean)):
        kept = recorded(model, tier, r.render(model, tier))
        text = kept.read_text(encoding="utf-8")
        assert arn.planted not in text and lint(kept, signed) == [], tier
        assert (r.markdown_text(r.LEAK_WITHHELD + arn.kind) in text) == (tier == "full"), tier
    older = r.build(ENGAGEMENT, scope.verify(*signed), None, r.load_notes(NOTES), renderer=r.NO_LATER_LANES[-1])
    kept = recorded(older, "full", r.render(older, "full"))
    assert arn.planted in kept.read_text(encoding="utf-8") and lint(kept, signed) == []
