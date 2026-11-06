"""The templates say only what the code does today (07 ES0, the truth slice)."""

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
