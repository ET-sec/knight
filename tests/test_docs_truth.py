"""The templates say only what the code does today (07 ES0, the truth slice)."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_the_data_handling_template_says_what_sealing_covers_and_what_it_leaves():
    """DATA-06: evidence, run records and loot are sealed per engagement and close shreds them; the audit
    chain and reports stay plaintext, plans are sealed, and close cannot reach backups, snapshots or quoted
    text."""
    data = (ROOT / "templates" / "data-handling.md").read_text()
    roe = (ROOT / "templates" / "rules-of-engagement.md").read_text()
    for text in (data, roe):
        assert "encryption per engagement is planned" not in text
        assert "encryption with a key per engagement is planned" not in text
    # The dated notice under section 3 says what is sealed, what is not, and what close cannot reach.
    notice = data.split("## 3. Storage and access", 1)[1].split("## 4.", 1)[0]
    assert "2026-10-30" in notice and "sealed" in notice and "0022" in notice
    assert "audit chain" in notice and "plaintext" in notice and "reports" in notice and "encrypted disk" in notice
    assert "passphrase" in notice and "letter" in notice
    assert "knight engagement close" in notice and "Time Machine" in notice and "agent client" in notice
    assert "Access logging and the vault are planned" in notice
    # The 2026-10-30 notice is kept as dated; a later line says plans are sealed now and what stays plaintext.
    assert "Notice (2026-10-31)" in notice and "plan file" in notice and "slice 2.2" in notice
    later = notice.split("**Notice (2026-10-31):**", 1)[1]
    assert "sealed to the engagement's key" in later and "written before slice 2.2" in later and "audit chain" in later
    for item in ("not readable on disk", "`knight engagement close` removes it with the engagement's sealed store", "decision 0022",
                 "SHA-256 of the plaintext the plan file seals", "`knight plan --json`", "`--calls-out`", "the rendered reports",
                 "`knight engagement close` names as kept", "Keep the Knight home on an encrypted disk"):
        assert item in later, item
    # Retention and destruction name close, and the copies close cannot reach are still deleted by hand.
    retention = data.split("## 6. Retention", 1)[1].split("## 7.", 1)[0]
    for item in ("Raw evidence", "Traffic captures"):
        row = next(line for line in retention.splitlines() if line.startswith(f"| {item} |"))
        assert "knight engagement close" in row and "backup" in row.lower(), row
    destruction = data.split("## 8. Destruction", 1)[1].split("## 9.", 1)[0]
    assert "Method: deletion of the files and every backup" not in destruction
    assert "knight engagement close" in destruction and "audit chain" in destruction
    # The legal hold is built: the chain sets it, close refuses under it, and a signed release lifts it.
    hold = data.split("## 7. Legal hold", 1)[1].split("## 8.", 1)[0]
    assert "not built" not in hold and "knight engagement hold release" in hold and "0033" in hold
    assert "sealed with a key per engagement" in roe
    # The Loot row promises only the scrub that is built: detected secrets in ZAP alerts and crawl pages, nothing more.
    loot = next(line for line in data.splitlines() if line.startswith("| Loot | Credentials"))
    assert "never values" not in loot and "kept as found" in loot and "LIMITATIONS.md" in loot, loot


def test_decisions_0022_and_0033_record_what_slice_2_1_built():
    """Slice 2.1 takes the two numbers the research reserved for it, each with a status line and a row in the index."""
    folder = ROOT / "docs" / "decisions"
    index = (folder / "README.md").read_text()
    for number, words in (("0022", ("writer card", "Argon2id", "0012")), ("0033", ("legal hold", "partial", "Time Machine"))):
        found = sorted(folder.glob(f"{number}-*.md"))
        assert len(found) == 1, f"decision {number}: {found}"
        text = found[0].read_text()
        assert text.startswith(f"# {number}: ") and "\nStatus: proposed, 2026-10-30" in text
        for word in words:
            assert word in text, f"decision {number} does not say {word!r}"
        assert f"| [{number}]({found[0].name}) |" in index
    # The amended item of 0012 points at the record that amends it, and the index row says so.
    team = (folder / "0012-team-queue-and-runner-transport.md").read_text()
    notes = team.split("## Notes", 1)
    assert len(notes) == 2 and "0022" in notes[1]
    row = next(line for line in index.splitlines() if line.startswith("| [0012]"))
    assert "0022" in row


def test_the_plan_docs_say_what_the_plan_code_does():
    """Slice 2.2: the plan hash excludes `sha256` and `recorded`, the reader refuses in the order records.py keeps, a
    borrowed name unwraps a key and is refused, and planning refuses claimed work before it writes anything."""
    decides = (ROOT / "docs" / "how-knight-decides.md").read_text()
    limits = (ROOT / "LIMITATIONS.md").read_text()
    adr22 = (ROOT / "docs" / "decisions" / "0022-evidence-sealed-per-engagement.md").read_text()
    adr10 = (ROOT / "docs" / "decisions" / "0010-deterministic-selector.md").read_text()
    threat = (ROOT / "docs" / "threat-model.md").read_text()
    for text in (decides, limits, adr10):
        assert "the plaintext document" not in text
    for text in (decides, adr10):
        assert "`sha256` and `recorded`" in text
    borrow = "a file that borrows a recorded name unwraps that engagement's key and is then refused"
    assert borrow in decides and borrow in limits
    for text in (decides, limits, adr22):
        assert "before it builds the graph from the chain" in text
        assert "before it reads the chain or asks" not in text
        assert "refuses while claimed work is still running, before it asks the advisor or writes anything" in text
        assert "a plan for an engagement with no key yet is refused at once" in text
        assert "the first plan is refused" not in text
        assert "a done call or a failed call in any lane" in text and "a failed web call" not in text and "has finished calls" not in text
        assert "administrator range entry lands after it" in text
    for text in (decides, limits):
        for step in ("cannot be read or is not a regular file", "a chain that is missing or broken" if text is decides
                     else "its chain is missing or broken", "knight evidence migrate`, ", "not valid JSON"):
            assert step in text, step
    assert "Without the chain, the graph and jobs done are checked only" not in threat
    assert "refuses a plan whose chain is missing or broken" in threat
    # The long row split: the plan clause no longer runs into the --log-driver clause.
    assert "for the graph, and every container Knight starts" not in limits


def test_the_rule_set_docs_say_what_the_registry_does():
    """The docs describe the rule set registry, what a knight-plan/2 plan records and the failure cap, and
    claim nothing pull request 2 builds."""
    decides = (ROOT / "docs" / "how-knight-decides.md").read_text()
    arch = (ROOT / "docs" / "architecture.md").read_text()
    for part in ("`knight-plan/2`", "`rule_modules`", "`rules_sha256`", "a change belongs in a new rule set",
                 "`[rules.\"<id>\".planner]`", "`failure_cap`", "`cap_key`", "`knight-plan/1`", "every lane"):
        assert part in decides, part
    assert "The candidate rule version is a field of the hashed plan" not in decides
    assert "The graph lists failed crawls by job" not in decides
    assert "rule set registry" in arch and "`knight-plan/2`" in arch and "Failed jobs" in arch
    assert "Today the only planner rule set" not in arch and "**Failed crawls.**" not in arch
    for text in (decides, arch):
        assert "knight plan --rules" not in text and "`--rules`" not in text


def test_the_wrapper_docs_say_what_slice_3_6_built():
    """The architecture, runtime, scout and maintenance pages and the container and images
    docstrings say how a wrapped call runs today, and the two wrappers are never the same word."""
    import re

    from knight import container, images

    # docs/architecture.md section 3: one sentence on the wrapped call, its entrypoint and its frames.
    loop = (ROOT / "docs" / "architecture.md").read_text().split("## 3. The harness loop", 1)[1].split("\n## ", 1)[0]
    wrapped = [s for s in loop.split(". ") if "in-image wrapper" in s]
    assert len(wrapped) == 1, "section 3 of docs/architecture.md holds no one sentence on the in-image wrapper"
    for phrase in ("`output`", "`--entrypoint`", "as it arrives", "final frame", "decision 0041", "lab name lookup"):
        assert phrase in wrapped[0], f"the wrapper sentence of docs/architecture.md does not say {phrase!r}"
    # docs/runtime.md: the shell script is the VM wrapper everywhere, defined beside the in-image wrapper it is not.
    runtime = (ROOT / "docs" / "runtime.md").read_text()
    assert not re.search(r"(?i)\bthe wrapper\b", runtime), "docs/runtime.md says the wrapper where it means vm/knight-re.sh"
    assert "the VM wrapper (`vm/knight-re.sh`" in runtime and "in-image wrapper" in runtime
    seventh = runtime.split("## 7. Operator rules", 1)[1].split("\n## ", 1)[0]
    assert "preload" not in seventh and "knight tools bake" not in seventh
    # docs/tools/scout.md: the builder raise names every place a Go release lives, and the output paragraph says frames
    # arrive as the capture reads them.
    scout = (ROOT / "docs" / "tools" / "scout.md").read_text()
    builder = next(line for line in scout.splitlines() if line.startswith("- **The wrapper's Go builder.**"))
    for phrase in ("`go-version`", "`wrapper/go.mod`", "`tests/fixtures/binding/exec_sha256.json`", "`knight tools scan`"):
        assert phrase in builder, f"the wrapper builder bullet does not say {phrase!r}"
    output = next(line for line in scout.splitlines() if line.startswith("The real nmap and naabu profiles end with"))
    assert "as it arrives" in output and "kill frame" in output and "final frame" in output
    # docs/maintenance.md: adding a Go module and refreshing the builder digest, with no version or digest named.
    maintenance = (ROOT / "docs" / "maintenance.md").read_text()
    go = maintenance.split("## The in-image wrapper's Go", 1)
    assert len(go) == 2, "docs/maintenance.md has no section on the in-image wrapper's Go"
    go = go[1].split("\n## ", 1)[0]
    module = go.split("### Adding a Go module", 1)[1].split("\n### ", 1)[0]
    for phrase in ("`check_go_sources`", "`GO_FOLDERS`", "Dependabot", "decision 0041", "`.github/CODEOWNERS`", "`import \"C\"`"):
        assert phrase in module, f"the Go module steps do not say {phrase!r}"
    digest = go.split("### Refreshing the builder digest", 1)[1]
    for phrase in ("`naabu/Dockerfile`", "`nmap/Dockerfile`", "`tests/live/images/wrapper-probe/Dockerfile`",
                   "`tests/test_images.py`", "`go-version`", "`wrapper/go.mod`", "`tests/fixtures/binding/exec_sha256.json`",
                   "`knight tools install`", "`knight tools scan`"):
        assert phrase in digest, f"the builder digest steps do not say {phrase!r}"
    assert not re.search(r"\d+\.\d+\.\d+|sha256:[0-9a-f]", go), "the Go section names a version or a digest, which no fact holds"
    # The module docstrings: a wrapped call's entrypoint, feed and consumer, and the folders that carry the wrapper.
    doc = container.__doc__ or ""
    for phrase in ("in-image wrapper", "`wrapped`", "`control_feed`", "wire.INTERVAL_SECONDS", "run.FramedCapture", "`consume`"):
        assert phrase in doc, f"the container docstring does not say {phrase!r}"
    doc = images.__doc__ or ""
    for phrase in ("WRAPPED", "`stage_wrapper`", "in-image wrapper"):
        assert phrase in doc, f"the images docstring does not say {phrase!r}"


def _safety_profiles() -> list[tuple[dict, dict]]:
    """Every profile file knight run can run today, with its catalog entry: a current or deprecated tool that is not
    grandfathered, in a catalog profile that is not planned."""
    import yaml

    tools = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]
    found = []
    for path in sorted((ROOT / "profiles").glob("*/*.yaml")):
        data = yaml.safe_load(path.read_text())
        entry = tools[data["tool"]]
        if entry["status"] not in ("current", "deprecated") or entry.get("grandfathered"):
            continue
        if data.get("catalog_profile") in entry.get("planned_profiles", []):
            continue
        found.append((data, entry))
    return found


def _safety_rows() -> dict[str, list[str]]:
    """The rows of the profile table in docs/SAFETY.md, by profile id: lane, class, effect, never-auto, default rate."""
    text = (ROOT / "docs" / "SAFETY.md").read_text()
    table = text.split("## What each profile does to a target", 1)[1].split("\n## ", 1)[0]
    rows: dict[str, list[str]] = {}
    for line in table.splitlines():
        if not line.startswith("| `"):
            continue
        # A fact marker (scripts/facts.py) holds no " | ", so cells split as before; it is dropped from each cell.
        cells = [re.sub(r"<!--fact:\w+-->", "", cell).strip() for cell in line.strip().strip("|").split(" | ")]
        assert len(cells) == 6, f"docs/SAFETY.md row does not have six cells: {line}"
        name = cells[0].strip("`")
        assert name not in rows, f"docs/SAFETY.md names {name} twice"
        rows[name] = cells[1:]
    return rows


def _safety_rate(data: dict, entry: dict) -> str:
    """The default rate of one profile, as docs/SAFETY.md words it, read from the profile, the catalog and the code that
    fills or caps the rate slot. A profile with no rate source this test knows fails, so a new one is never left out."""
    import re

    from knight import profile

    argv = [arg for template in data["argv_by_profile"].values() for arg in template]
    if "{limits.requests_per_second_per_target}" in argv:
        text = f"{profile.DEFAULT_RATE} a second per target"
        caps = {"crawler": (ROOT / "crawler" / "crawl.py", r"a\.rate = min\(a\.rate, ([0-9.]+)\)"),
                "zap": (ROOT / "zap" / "baseline.py", r"\nMAX_RATE = ([0-9.]+)")}
        if data["build"] in caps:
            path, pattern = caps[data["build"]]
            match = re.search(pattern, path.read_text())
            assert match, f"{path.name} no longer caps the rate where this test reads it"
            text += f", capped at {float(match.group(1)):g}"
        return text
    if "{osint.interval_seconds}" in argv:
        rate = entry["osint"]["rate"]
        text = f"{rate['requests']} a second" if rate["per_seconds"] == 1 else f"{rate['requests']} every {rate['per_seconds']} seconds"
        budget = (data.get("broker") or {}).get("budget")
        if budget:
            text += f", {budget['requests']} per {budget['per_days']} days per key"
        return text
    if "--gap" in argv:
        gap = argv[argv.index("--gap") + 1]
        unit = "second" if gap == "1" else "seconds"
        return f"{data['inputs']['sends']['default']} sends, {gap} {unit} apart"
    raise AssertionError(f"{data['id']}: no rate source this test knows; say its rate in docs/SAFETY.md and read it here")


def test_safety_md_names_every_current_profile_and_its_rate():
    """docs/SAFETY.md has one row for each profile knight run can run, and no other, with its lane,
    class, never-auto effects from the catalog and a default rate; and it says where the boundary is."""
    rows = _safety_rows()
    profiles = _safety_profiles()
    assert sorted(rows) == sorted(data["id"] for data, _ in profiles)
    for data, entry in profiles:
        lane, klass, effect, never_auto, rate = rows[data["id"]]
        assert lane == data["lane"] and klass == data["class"], data["id"]
        if data.get("catalog_profile") and "profiles" in entry:
            assert klass == entry["profiles"][data["catalog_profile"]], data["id"]
        effects = set(entry.get("never_auto", [])) | set(entry.get("profile_never_auto", {}).get(data.get("catalog_profile"), []))
        assert never_auto == (", ".join(sorted(effects)) or "none"), data["id"]
        assert effect and rate, data["id"]
    text = (ROOT / "docs" / "SAFETY.md").read_text()
    boundary = text.split("## The boundary", 1)[1].split("\n## ", 1)[0]
    for phrase in ("signed scope", "the gate", "`--dry-run`", "`knight run --calls", "`knight plan", "`knight ci",
                   "writes no record", "starts no container",
                   # The one-call dry run verifies as a run does (tests/test_run.py checks read_only is False there).
                   "may record the engagement's passkey settings", "verify the scope read only",
                   "letter or internal mode", "`knight scope verify`"):
        assert phrase in boundary, f"the boundary section of docs/SAFETY.md does not say {phrase!r}"


def test_safety_md_rates_match_the_profiles():
    """Each default rate in docs/SAFETY.md is the one the profile, the catalog and the tool's own cap give, so the doc
    cannot drift from the files Knight runs."""
    rows = _safety_rows()
    for data, entry in _safety_profiles():
        assert data["id"] in rows, f"docs/SAFETY.md has no row for {data['id']}"
        assert rows[data["id"]][4] == _safety_rate(data, entry), data["id"]


def test_the_tool_pages_say_run_py_refuses_each_refused_field():
    """M5 prep, an unrouted record field fails closed: the paragraph of the tool pages that names a parser and its record
    field says run.py refuses that field while the field is in run.REFUSED_FIELDS, and only then, so the clause comes
    out of the page in the commit that gives the field its branch. It holds with no field refused too: then no paragraph
    may say it, so the last field's branch cannot leave its clause behind."""
    from knight import parse, run

    clause = ("run.py refuses the field until its part adds a branch (`src/knight/run.py` `REFUSED_FIELDS`), so a call"
              f" through this parser fails as `{run.UNROUTED_FIELD}`.")
    paragraphs = [
        (page.name, paragraph)
        for page in sorted((ROOT / "docs" / "tools").glob("*.md"))
        for paragraph in page.read_text().split("\n\n")
    ]
    refused = {name: field for name, field in parse.RECORD_FIELD.items() if field in run.REFUSED_FIELDS}
    # Checked first and whatever the table holds: a paragraph that says run.py refuses a field, or that a call fails as
    # unrouted_field, must name a parser whose field is still refused.
    for page, text in paragraphs:
        if "run.py refuses the field" in text or f"fails as `{run.UNROUTED_FIELD}`" in text:
            assert any(f"`{name}`" in text and f"`{field}`" in text for name, field in refused.items()), (
                f"docs/tools/{page}: a paragraph says run.py refuses a field, or a call fails as {run.UNROUTED_FIELD},"
                " for no parser whose field run.REFUSED_FIELDS holds; take the clause out of that paragraph")
    for name, field in refused.items():
        found = [(page, text) for page, text in paragraphs if f"`{name}`" in text and f"`{field}`" in text]
        assert found, f"no paragraph of docs/tools names {name} and its record field {field}"
        for page, text in found:
            assert clause in text, f"docs/tools/{page}: the paragraph on {name} does not say run.py refuses {field}"


def _crawler_exit() -> tuple[int, str]:
    """The crawler's exit for a crawl that reached nothing and the line it writes to stderr, read from crawl.py's text,
    since importing it needs Scrapling and would leave bytecode in the image build folder."""
    source = (ROOT / "crawler" / "crawl.py").read_text()
    code = re.search(r"\nNOT_REACHED = (\d+)\n", source)
    line = re.search(r'\n {8}print\("([^"]+)", file=sys\.stderr\)\n {8}return NOT_REACHED\n', source)
    assert code and line, "crawl.py no longer sets NOT_REACHED or writes its stderr line where this test reads them"
    return int(code.group(1)), line.group(1)


def test_the_crawler_docs_say_a_crawl_that_reaches_nothing_fails_with_exit_4():
    """Z-empty-scan: docs/tools/web.md and crawler/README.md say a crawl whose seeds got no HTTP status fails with exit
    4, which Knight records as a failed call whose reason reads `tool exited with 4`, what that exit means while the
    reason does not say it in words, and what counts as reached. The code behind each claim is read here too."""
    import yaml

    from knight import graph, run

    code, stderr = _crawler_exit()
    assert code == 4
    # The crawler runs unwrapped (its profile declares no output), so a non-zero exit other than 137 gets no hint after
    # the code, and it is the tool's own exit, which a crawl's failure cap counts.
    profile = yaml.safe_load((ROOT / "profiles" / "web" / "scrapling.fetch.yaml").read_text())
    assert "output" not in profile
    assert run._exit_hint(code, None, {}, None, {}) == ("", "tool_exit")
    assert "tool_exit" in graph.COUNTED_FAILURES
    reason = f"`tool exited with {code}`"
    web = (ROOT / "docs" / "tools" / "web.md").read_text().split("### Scrapling", 1)[1].split("\n### ", 1)[0]
    readme = (ROOT / "crawler" / "README.md").read_text()
    for page, text in (("docs/tools/web.md", web), ("crawler/README.md", readme)):
        found = [p for p in text.split("\n\n") if "reaches nothing" in p]
        assert len(found) == 1, f"{page}: {len(found)} paragraphs say what a crawl that reaches nothing does"
        paragraph = found[0]
        for phrase in (f"exits {code}", reason, "failed call", "in words yet", '`"reached": false`', "any HTTP status",
                       "a 404, 500, 429 or 503", "one page and no links is reached", "fails to connect",
                       "times out before a status line"):
            assert phrase in paragraph, f"{page}: the paragraph on a crawl that reaches nothing does not say {phrase!r}"
    # The tool page names the stderr line the evidence keeps and the failure cap the exit counts toward.
    [paragraph] = [p for p in web.split("\n\n") if "reaches nothing" in p]
    for phrase in (f"`{stderr}`", "evidence", "`tool_exit`", "`web.first-crawl`", '`"reached": true`', "0 pages"):
        assert phrase in paragraph, f"docs/tools/web.md: the paragraph on a crawl that reaches nothing does not say {phrase!r}"


# The timeouts stop never skips a seed, so a site that stalls on its discovery files is still asked for its home
# page, at the cost of one more request timeout: the sentence each crawler doc carries.
EVERY_SEED_SENT = ("Three timeouts in a row stop the crawl only once every seed has been sent",
                   "a site that stalls on its discovery files is still asked for `/`",
                   "one more request timeout, 20 seconds at most", "Only the crawl's own deadline can stop it before every seed is sent")


def _seeds_and_timeouts() -> tuple[list[str], int]:
    """The seed paths in the order the crawl sends them and the timeouts in a row that stop it, read from crawl.py's
    text."""
    source = (ROOT / "crawler" / "crawl.py").read_text()
    seeds = re.search(r"\nSEEDS = \(([^)]*)\)\n", source)
    stop = re.search(r"\nMAX_TIMEOUTS = (\d+)\n", source)
    assert seeds and stop, "crawl.py no longer sets SEEDS or MAX_TIMEOUTS where this test reads them"
    return re.findall(r'"([^"]+)"', seeds.group(1)), int(stop.group(1))


def test_the_crawler_docs_say_the_timeouts_stop_never_skips_the_home_page():
    """The crawl sends its three discovery files before `/` (docs/lessons.md T5), and three timeouts in a row stop it
    only once every seed has been sent, so a site that stalls on those files is still asked for `/`, at the cost of one
    more request timeout. crawl.py's docstring, docs/tools/web.md and crawler/README.md say so; the seed order and the
    count are read from crawl.py."""
    order, stop = _seeds_and_timeouts()
    assert stop == 3 and order.index("/") == 3, (order, stop)
    source = (ROOT / "crawler" / "crawl.py").read_text()
    docstring = " ".join(source.split('"""', 2)[1].split())
    for phrase in ("no seed the crawl sent got one", "MAX_TIMEOUTS timeouts in a row stop the crawl only once every seed has had its answer or its error",
                   "one more request timeout (20 seconds at most)"):
        assert phrase in docstring, f"crawler/crawl.py: the docstring does not say {phrase!r}"
    web = (ROOT / "docs" / "tools" / "web.md").read_text().split("### Scrapling", 1)[1].split("\n### ", 1)[0]
    readme = (ROOT / "crawler" / "README.md").read_text()
    for page, text in (("docs/tools/web.md", web), ("crawler/README.md", readme)):
        [paragraph] = [" ".join(p.split()) for p in text.split("\n\n") if "reaches nothing" in p]
        for phrase in EVERY_SEED_SENT:
            assert phrase in paragraph, f"{page}: the paragraph on a crawl that reaches nothing does not say {phrase!r}"


def test_the_zap_pages_say_a_baseline_that_reaches_nothing_fails_with_exit_4_and_what_counts_as_reached():
    """docs/tools/web.md and zap/README.md say a baseline scan that reaches nothing fails with exit 4,
    which Knight records with the reason `tool exited with 4`, that reached needs the wrapper's own GET answered and one
    reply ZAP's history marks as sent, whatever its status, and that every other history entry is counted and named and
    fails nothing. The words are held to the wrapper's own: its exit codes, its sent type and its kinds."""
    wrapper = (ROOT / "zap" / "baseline.py").read_text()
    assert 'SENT_TYPES = {"TYPE_SPIDER": 2}' in wrapper
    assert 'KINDS = ("positive", "never_sent", "made_up_after_failure", "made_up", "unknown", "oversized")' in wrapper
    assert "\nMAX_MESSAGES = 500\n" in wrapper and "\nMAX_UNKNOWN = 20  #" in wrapper
    assert "Exit 2 is an argument out of range, 3 a scan error, and 4 a scan that reached nothing." in " ".join(wrapper.split())
    web = (ROOT / "docs" / "tools" / "web.md").read_text()
    zap = web.split("### ZAP", 1)[1].split("**What it records.**", 1)[0]
    readme = (ROOT / "zap" / "README.md").read_text()
    # The summary no longer counts messages, and a target that answers once and then nothing fails too.
    assert "messages seen" not in zap and "A target that never answers fails the call." not in zap
    # Read with its line breaks as spaces, since zap/README.md wraps its lines.
    for page, text in (("docs/tools/web.md", " ".join(zap.split())), ("zap/README.md", " ".join(readme.split()))):
        for phrase in ("reaches nothing fails with exit 4", "no report", "`tool exited with 4`", "failed call", "`GET /`",
                       "HTTP status line", "marks as sent", "history type `TYPE_SPIDER`", "100 to 599",
                       "Any status counts, 404, 500, 301 and 302 included", "counted and named", "never fails the scan",
                       "Exit 3 is a scan error", "LIMITATIONS.md#known-gaps", "run record", "chain entry",
                       "`failure tool_exit; class tool`", "cannot tell", "a non-zero timestamp", "from its first entry",
                       "at most 500 entries", "the summary's `read`", "Up to 20 unknown entries", "the rest are counted"):
            assert phrase in text, f"{page}: {phrase}"
        for kind in ("never_sent", "made_up_after_failure", "made_up", "unknown", "oversized"):
            assert f"`{kind}`" in text, f"{page}: {kind}"
        assert "counted and never judged" in text, page
    assert "ZAP never starts" in zap and "Server Name Indication (SNI)" in zap and "no certificate check" in zap
    assert "the wrapper's own request and its answer" in zap and "the origin's history entries by kind" in zap


def test_the_zap_rate_rule_pages_say_the_wrappers_own_get_is_sent_outside_it_and_before_zap_starts():
    """Before ZAP starts, the baseline wrapper sends one `GET /` of its own, which ZAP's
    rate rule cannot hold and which reaches the target even when ZAP will not take the rule. Every page that says the
    rule holds ZAP's requests, or that nothing is scanned without it, says so too."""
    wrapper = (ROOT / "zap" / "baseline.py").read_text()
    # The own GET runs before ZAP starts, and scan() sets the rate rule on the running ZAP after it.
    main = wrapper.split("\ndef main(", 1)[1]
    assert main.index("own = reach(a)") < main.index("subprocess.Popen(cmd") < main.index("scan(a, zap, summary)")
    assert "nothing was scanned" in wrapper.split("\ndef scan(", 1)[1].split("\ndef ", 1)[0]
    safety = (ROOT / "docs" / "SAFETY.md").read_text()
    row = next(line for line in safety.splitlines() if line.startswith("| `zap.baseline` |"))
    capped = next(line for line in safety.splitlines() if line.startswith("- **Capped.**"))
    web = (ROOT / "docs" / "tools" / "web.md").read_text()
    rate = next(line for line in web.splitlines() if line.startswith("- A ZAP rate limit rule holds requests"))
    docstring = " ".join(str(wrapper.split('"""', 2)[1]).split())
    for where, text in (("docs/SAFETY.md zap.baseline row", row), ("docs/SAFETY.md Capped", capped),
                        ("docs/tools/web.md rate rule", rate), ("zap/baseline.py docstring", docstring)):
        for phrase in ("Before ZAP starts", "one `GET /` of its own" if where != "zap/baseline.py docstring" else "one GET / of its own",
                       "outside ZAP's rate rule", "even when ZAP will not take the rule"):
            assert phrase in text, f"{where}: {phrase}"


def test_the_zap_readme_says_a_new_release_reads_the_history_types_and_the_made_up_phrases_again():
    """zap/baseline.py judges ZAP's history by numbers and phrases copied from one ZAP
    release, so zap/README.md's steps for a new release say to read them again from the new jar and add-ons and
    update each copy and the file and class its comment names. Every name the step gives is one the wrapper sets."""
    wrapper = (ROOT / "zap" / "baseline.py").read_text()
    readme = (ROOT / "zap" / "README.md").read_text()
    step = " ".join(readme.split("To move to a new ZAP release:", 1)[1].split("\n\n", 1)[0].split())
    for name in ("TYPE_TEMPORARY", "TYPE_SPIDER_TEMPORARY", "SENT_TYPES", "MADE_UP"):
        assert f"\n{name} = " in wrapper, name
        assert f"`{name}`" in step, name
    for phrase in ("read the constants of `HistoryReference` again from the new jar", "search the new jar and add-ons",
                   "the phrases ZAP makes up", "the file and class each comment names",
                   "test_the_history_types_the_baseline_judges_by_are_the_constants_of_the_jar_the_image_ships"):
        assert phrase in step, phrase
    tests = (ROOT / "tests" / "test_zap.py").read_text()
    assert "def test_the_history_types_the_baseline_judges_by_are_the_constants_of_the_jar_the_image_ships(" in tests


def test_the_guard_by_hand_section_names_the_counting_check_and_its_exit_4():
    """A guard whose counting rules a kernel refuses, or that finds one missing at its check,
    exits 4 before its ready file with one fixed line, and the section an operator reads to see why says so."""
    guard_sh = (ROOT / "guard" / "guard.sh").read_text()
    assert 'echo "guard_uncounted: $family $why" >&2; exit 4' in guard_sh
    maintenance = (ROOT / "docs" / "maintenance.md").read_text()
    section = maintenance.split("## Running the guard by hand", 1)[1].split("\n## ", 1)[0]
    for item in ("connmark-once counting pair", "reopen rule", "`guard_uncounted: ipv4|ipv6 refused|missing`",
                 "exits 4", "without writing the ready file", "`guard.sh counts`"):
        assert item in section, item


def test_the_guard_says_which_missing_matches_stop_it_with_exit_4_and_which_under_set_eu():
    """A brokered guard's first use of the owner match, and every address guard's first use of
    the conntrack match, is now a counting rule, which the guard runs inside its own check. A kernel without either
    match, or without connmark, makes the guard print `guard_uncounted` and exit 4, never fail under set -eu, and the
    header and the section an operator reads say so, with the line that names the missing match."""
    header = (ROOT / "guard" / "guard.sh").read_text().split("\nset -eu\n", 1)[0]
    flat = " ".join(line.removeprefix("#").strip() for line in header.splitlines())
    assert "the rt, u32 or hl match fails a rule under set -eu" in flat
    assert "owner match fails a rule" not in flat and "hl or owner" not in flat
    assert ("One without the connmark or conntrack match, or a brokered guard's kernel without the owner match, fails a "
            "counting rule first, so the guard prints `guard_uncounted: <family> refused` and exits 4") in flat
    maintenance = (ROOT / "docs" / "maintenance.md").read_text()
    section = maintenance.split("## Running the guard by hand", 1)[1].split("\n## ", 1)[0]
    assert "as a kernel without the connmark match does" not in section
    for item in ("as a kernel without the connmark, conntrack or owner match does",
                 "the `iptables` or `ip6tables` line printed just before it names the missing match"):
        assert item in section, item
def _section(text, start, end):
    return text.split(start, 1)[1].split(end, 1)[0]


# The advisor's view carries a target's own strings, cleaned and
# cut but never read, so a host name inside one is sent as written (tests/test_advisor.py plants one and expects it).
NOT_READ_SENTENCE = ("Knight writes no host name, address or URL of yours into what it sends: each target is a numbered "
                     "stand-in. The product, version and header strings are your systems' own words. Knight removes "
                     "control characters and cuts each at 256 characters, and does not read what they say: if one of them "
                     "contains a host name, an address or a secret, it is sent as written. Page content, loot and evidence "
                     "are never sent.")
NEVER_SENT_ABSOLUTE = "Host names, addresses, URLs, page content, loot and evidence are never sent."


def test_the_data_handling_template_says_which_target_text_reaches_a_hosted_model_and_where_the_call_is_recorded():
    """Data method DM5: the advisor's view sends the service, product and version strings and the header technologies a
    target wrote, cleaned and capped (advisor.py, `untrusted_text`), and the audit chain, not a run record, keeps the
    model call's hashes (consult.py, `advisor_call` and `advisor_reply`)."""
    data = (ROOT / "templates" / "data-handling.md").read_text()
    models = _section(data, "## 5. Model providers", "## 6.")
    assert "Raw target text does not." not in models
    assert "The run records which model saw which evidence hash." not in models
    for item in ("service, product and version strings", "header", "tier", "jobs already done", "outside the tester's machine",
                 "`advisor_call`", "`advisor_reply`", "audit chain", "sealed plan", "65,536 characters", "hash and length",
                 NOT_READ_SENTENCE):
        assert item in models, item
    assert NEVER_SENT_ABSOLUTE not in data
    collects = _section(data, "## 2. What Knight collects", "## 3.")
    row = next(line for line in collects.splitlines() if line.startswith("| Model call records |"))
    assert "Run records" not in row and "audit chain" in row and "sealed plan" in row, row


def test_the_data_handling_template_says_what_close_cannot_reach_and_what_it_leaves():
    """Data method DM5: section 8 names every item of close.UNREACHED and the files close leaves in place."""
    import sys
    sys.path.insert(0, str(ROOT / "src"))
    from knight import close

    data = (ROOT / "templates" / "data-handling.md").read_text()
    destruction = _section(data, "## 8. Destruction", "## 9.")
    # One phrase for each line close prints; a new line there fails here until the template says it too.
    assert len(close.UNREACHED) == 5
    for item in ("Time Machine backups", "local snapshots", "agent client transcripts", "exported by hand", "event log"):
        assert item in destruction, item
    for item in ("rendered reports", "the daemon's log", "scheduler journal", "approvals ledger", "key file",
                 "written before slice 2.2"):
        assert item in destruction, item


def test_the_data_policy_page_says_what_close_leaves_and_sets_no_default_retention():
    """Data method DM5: docs/data-handling.md, for a client's security lead, names the six classes, says retention is
    set per engagement with no default yet, prints no proposed period, and names what close cannot reach."""
    page = (ROOT / "docs" / "data-handling.md").read_text()
    for cls in ("A. Your content", "B. The proof record", "C. Your deliverables", "D. Operations files", "E. Keys",
                "F. What leaves the machine"):
        assert f"| {cls} |" in page, cls
    retention = _section(page, "## Retention", "## Known limits")
    assert "set per engagement" in retention and "No default period exists yet" in retention
    assert "deletes nothing by age" in retention
    assert not re.search(r"\b\d+ (?:days|years)\b", page), "no retention period is printed until the owner sets one"
    leaves = _section(page, "### What close leaves", "## Retention")
    for item in ("Reports and exports", "the daemon's log", "event log", "scheduler journal", "approvals ledger", "key file",
                 "Backups or disk snapshots", "Chat transcripts", "copied out by hand"):
        assert item in leaves, item
    model_row = next(line for line in page.splitlines() if line.startswith("| An AI model provider outside the tester's machine |"))
    assert "tier" in model_row and "jobs already done" in model_row, model_row
    assert "No host names, addresses, URLs" not in model_row, model_row
    assert NOT_READ_SENTENCE in page and NEVER_SENT_ABSOLUTE not in page
    assert "65,536 characters" in page and "hash and length" in page
    index = (ROOT / "docs" / "README.md").read_text()
    assert "| [data-handling.md](data-handling.md) |" in index
