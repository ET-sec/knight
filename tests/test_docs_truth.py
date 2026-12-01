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
    """The docs describe the rule set registry, what a knight-plan/2 plan records and the failure cap. `knight plan
    --rules` is built, and it is named in how-knight-decides.md; the architecture
    page does not name it."""
    decides = (ROOT / "docs" / "how-knight-decides.md").read_text()
    arch = (ROOT / "docs" / "architecture.md").read_text()
    for part in ("`knight-plan/2`", "`rule_modules`", "`rules_sha256`", "a change belongs in a new rule set",
                 "`[rules.\"<id>\".planner]`", "`failure_cap`", "`cap_key`", "`knight-plan/1`", "every lane"):
        assert part in decides, part
    assert "The candidate rule version is a field of the hashed plan" not in decides
    assert "The graph lists failed crawls by job" not in decides
    assert "rule set registry" in arch and "`knight-plan/2`" in arch and "Failed jobs" in arch
    assert "Today the only planner rule set" not in arch and "**Failed crawls.**" not in arch
    assert "`knight plan --rules <id>`" in decides
    assert "always plans with it" not in decides and "this version holds one set" not in decides
    assert "knight plan --rules" not in arch and "`--rules`" not in arch
    # The advisor refusal under ai-1 and mcp-1 is on the path that makes a plan; the dry run asks no advisor under any set.
    assert "`knight plan` refuses to make a plan while `[advisor]`" in decides
    assert "`knight plan --dry-run` asks no advisor under any set" in decides
    assert "`knight plan` refuses while `[advisor]`" not in decides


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


# M3b decision D2, section 7: the text decision 0020 point 6 carries word for word.
KNIGHT_NET_AMENDMENT = (
    "Amended 2026-11-07 (M3b decision D2). Inside `knight-net`, a Knight-only VM built from this template for "
    "exploit-class web work, a web call that needs the network runs under `runc` behind its per-call egress guard, and "
    "the call's record and chain entry carry the basis `confined_vm_runc`, written only when doctor's knight-net rows "
    "passed inside the call. `runsc` stays the class for every network-none call. The reason is structural: a guard's "
    "rules live in the Linux network namespace, and a gVisor tool's frames and loopback do not pass through it, so a "
    "gVisor tool behind a guard would be an unguarded tool. The layers in `knight-net` are the Mac-side profile, the "
    "per-call guard, a seccomp profile per lane and the recreate rule; a frame-level guard that could hold a gVisor tool "
    "is its own item in the gap ledger. Never on Docker Desktop."
)


def test_decision_0020_carries_the_knight_net_amendment_and_its_recreate_rule():
    """Point 6 of decision 0020 carries the amendment for
    knight-net verbatim, its recreate rule and its rootless daemon; the Consequences bullet says why guarded calls stay
    refused under runsc; the record names its editions; and decision 0007 notes the isolation basis."""
    import re

    folder = ROOT / "docs" / "decisions"
    text = (folder / "0020-knight-re-confined-vm.md").read_text()
    point = text.split("\n6. **", 1)[1].split("\n7. **", 1)[0]
    flat = re.sub(r"\s+", " ", point)
    assert KNIGHT_NET_AMENDMENT in flat, "point 6 does not carry the knight-net amendment word for word"
    for phrase in ("`confined_vm_runc`", "Never on Docker Desktop",
                   "a gVisor tool behind a guard would be an unguarded tool"):
        assert phrase in flat, f"point 6 does not say {phrase!r}"
    # The recreate rule (C5): per engagement always, after exploit work only when it reached off the lab, and on a
    # doctor failure or an unstopped mark; the fast recreate belongs to a later pull request.
    for phrase in ("per engagement", "every address the call reached was the lab's", "off the lab",
                   "M3b pull request 13", "doctor failure", "`unstopped`", "fast recreate"):
        assert phrase in flat, f"point 6's recreate rule does not say {phrase!r}"
    # The rootless daemon (C8), and the fallback if a measurement fails.
    for phrase in ("runs rootless", "ADR 0007", "no gVisor for a networked call", "is made rootful",
                   "section 9", "no override"):
        assert phrase in flat, f"point 6's rootless daemon does not say {phrase!r}"
    # The Consequences bullet says why the refusal is structural, where the measured error came from, and where the
    # frame-level guard lives.
    consequences = text.split("## Consequences", 1)[1].split("\n## ", 1)[0]
    bullet = next(line for line in consequences.splitlines() if "stay refused under `runsc`" in line)
    for phrase in ("structural", "network namespace", "frames and loopback", "a configuration Knight never runs",
                   "GA-316"):
        assert phrase in bullet, f"the runsc Consequences bullet does not say {phrase!r}"
    assert "- Guarded network calls stay refused under `runsc`: the egress guard's iptables rules fail there" not in text
    # The editions: solo built on the Mac, team and enterprise design only, the other environments not built.
    editions = text.split("\n## Editions\n", 1)
    assert len(editions) == 2, "decision 0020 has no Editions section"
    editions = re.sub(r"\s+", " ", editions[1].split("\n## ", 1)[0])
    for phrase in ("In solo mode, `knight-re` and `knight-net` run on the Mac only", "Team and enterprise are design only", "Linux", "cloud", "Windows", "Kubernetes",
                   "none is built"):
        assert phrase in editions, f"the Editions section does not say {phrase!r}"
    # Decision 0007's dated note names the basis, where it is written, and how exploit class passes the rootless rule.
    notes = (folder / "0007-rootless-containers.md").read_text().split("## Notes", 1)[1]
    note = next(line for line in notes.splitlines() if line.startswith("- Note, 2026-11-07:"))
    for phrase in ("`isolation_basis`", "`confined_vm_runc`", "`ci_stand_in`", "`rootful_override`", "`call` entry",
                   "`rootless_refusal`", "rootless", "no override", "0020", "later fix commit",
                   "cannot be reached while the net runtimes row requires rootless"):
        assert phrase in note, f"decision 0007's note does not say {phrase!r}"


def test_runtime_md_names_why_guarded_calls_stay_refused_under_runsc():
    """The measured row keeps what was measured and says in one sentence why
    the refusal is structural."""
    runtime = (ROOT / "docs" / "runtime.md").read_text()
    measured = runtime.split("## 9. Measured", 1)[1].split("\n## ", 1)[0]
    row = next(line for line in measured.splitlines() if line.startswith("| Guarded network calls under `runsc` |"))
    assert "the egress guard's iptables rules fail (\"Protocol not supported\"), so guarded calls under `runsc` stay refused" in row
    for phrase in ("structural", "the guard itself", "network namespace", "frames and loopback"):
        assert phrase in row, f"the runsc row of docs/runtime.md does not say {phrase!r}"


def test_the_knight_net_use_block_installs_the_tools_before_it_exports_their_images():
    """On a Knight home that never ran `knight tools install`, `knight net images export`
    refuses with tool_not_installed, and section 12's use block began at the export."""
    runtime = (ROOT / "docs" / "runtime.md").read_text()
    section = runtime.split("\n## 12. knight-net", 1)[1].split("\n## ", 1)[0]
    use = section.split("### Use", 1)[1].split("```", 2)[1]
    commands = [line.split("#", 1)[0].strip() for line in use.splitlines() if line.strip()]
    assert "knight tools install" in commands, commands
    assert commands.index("knight tools install") < commands.index("knight net images export"), commands
    assert commands[0] == "knight tools install", commands


def test_the_knight_net_use_block_says_build_runs_once_per_instance_as_the_build_says_it():
    """A second build of an instance stops at the name check, since
    the rootless daemon's own socket holds the word docker. vm/provision-net.sh then says so, and the use block's build
    line says it in the same words."""
    words = "build runs once per instance: vm/knight-net.sh delete, then create"
    runtime = (ROOT / "docs" / "runtime.md").read_text()
    section = runtime.split("\n## 12. knight-net", 1)[1].split("\n## ", 1)[0]
    use = section.split("### Use", 1)[1].split("```", 2)[1]
    build = [line for line in use.splitlines() if line.startswith("vm/knight-net.sh build ")]
    assert len(build) == 1 and words in build[0].split("#", 1)[1], build
    script = (ROOT / "vm" / "provision-net.sh").read_text()
    message = f'echo "provision-net: this guest already holds a rootless Docker daemon; {words}" >&2'
    assert message in script, "vm/provision-net.sh does not name a second build in the use block's words"


def test_the_rootless_daemon_paragraph_says_the_second_build_message_rests_on_run_3s_measured_listing():
    """No guest built twice had been looked at with ss before. Run
    3 on the Mac, at 472855e5, read a built guest's whole listing, and tests/test_vm_wrappers.py replays
    it. The paragraph that names the message, and the script's comment above the check, say the listing was measured
    there, and the paragraph still says what the build does when a listing lacks that socket. The
    maintainer merges by rebase, so a branch commit's hash is not on main, and run 3 is defined nowhere in the
    repository. The paragraph names the fixture that holds the listing, whose header says where it was read."""
    runtime = (ROOT / "docs" / "runtime.md").read_text()
    section = runtime.split("\n## 12. knight-net", 1)[1].split("\n## ", 1)[0]
    daemon = section.split("### The rootless daemon", 1)[1].split("\n### ", 1)[0]
    said = "says that build runs once per instance. That message rests on a listing measured on the Mac in run 3:"
    assert said in daemon, "the rootless daemon paragraph does not say the second-build listing was measured in run 3"
    rest = daemon.split(said, 1)[1].split("\n", 1)[0]
    assert "not yet measured" not in daemon and "`/run/user/501/docker.sock`" in rest, rest
    fixture = "tests/fixtures/vm/ss-Hlx-knight-net-472855e5-run3.txt"
    assert f"kept as `{fixture}`, whose header says where it was read" in rest and (ROOT / fixture).is_file(), rest
    assert "commit 472855e5" not in daemon, daemon
    assert "the build still stops, with the generic message" in rest, rest
    script = (ROOT / "vm" / "provision-net.sh").read_text().splitlines()
    check = script.index("if printf '%s\\n' \"$sockets\" | grep -q -e docker -e containerd; then")
    top = check
    while script[top - 1].startswith("#"):
        top -= 1
    comment = " ".join(line.lstrip("# ") for line in script[top:check])
    assert script[top].startswith("# The whole line, not one field:") and "measured on the Mac in run 3" in comment, comment
    assert "No guest built twice has been read" not in comment, comment


def test_runtime_md_says_the_load_checks_the_bytes_it_loads_and_names_the_unit_listing_it_judged():
    """The load waits for knight-net's socket before it checks anything, reads
    the manifest once and loads each tar from a private copy it hashed; the build prints the unit file listing it
    judged; and on a machine whose rootful daemon runs containers the listing's pattern also names their scope units,
    none of which the guest should have."""
    runtime = (ROOT / "docs" / "runtime.md").read_text()
    section = runtime.split("\n## 12. knight-net", 1)[1].split("\n## ", 1)[0]
    daemon = section.split("### The rootless daemon", 1)[1].split("\n### ", 1)[0]
    for phrase in ("prints the listing it judged, before its verdict",
                   "On a machine whose rootful daemon runs containers, the pattern also lists transient scope units",
                   "None is expected in the guest", "one would stop the build"):
        assert phrase in daemon, f"the rootless daemon paragraph does not say {phrase!r}"
    load = section.split("### Image export and load", 1)[1].split("\n### ", 1)[0]
    for phrase in ("waits for knight-net's Docker socket before it checks anything", "reads the manifest once",
                   "loads each tar from a private copy", "hashes that copy again"):
        assert phrase in load, f"the image export and load paragraph does not say {phrase!r}"


def test_runtime_md_says_the_load_needs_free_space_for_the_largest_tar_as_the_load_says_it():
    """The load copies each tar into a private folder in
    the operator's temporary folder, so it needs room there for the largest tar, and its refusal says so when a copy
    finds none."""
    runtime = (ROOT / "docs" / "runtime.md").read_text()
    section = runtime.split("\n## 12. knight-net", 1)[1].split("\n## ", 1)[0]
    load = section.split("### Image export and load", 1)[1].split("\n### ", 1)[0]
    said = "The load needs free space in the operator's temporary folder for the largest tar (about 1.2 GB today)"
    assert said in load, "the image export and load paragraph does not say the load needs free space for the largest tar"
    script = (ROOT / "vm" / "knight-net.sh").read_text()
    assert "the load needs free space there for the largest tar" in script, "vm/knight-net.sh does not say so"
    # A bare mktemp -d on macOS takes the user's folder under /var/folders before
    # `$TMPDIR`, so the load names the folder the paragraph names in its template.
    folder = "that folder is `TMPDIR`, or `/tmp` when it is unset or empty, on the Mac as on Linux"
    assert folder in load and "`knight-net-load.` and eight random characters" in load, load
    assert '  work=$(mktemp -d "${TMPDIR:-/tmp}/knight-net-load.XXXXXXXX")\n' in script, "the load's template moved"


def test_runtime_md_names_the_net_doctor_role_and_every_wrapper_command():
    """docs/runtime.md describes knight-net beside knight-re: doctor's net role and its
    two rows, every command vm/knight-net.sh takes and every probe it runs, the image export and load, the knight-net
    rows of the measured table, and the residual risks of decision D2 as they apply."""
    import re

    from knight import doctor

    runtime = (ROOT / "docs" / "runtime.md").read_text()
    # Section 6 names every role doctor takes, the net role included.
    assert f"`knight doctor --role {{{','.join(doctor.ROLES)}}}`" in runtime, "section 6 does not name every doctor role"
    parts = runtime.split("\n## 12. knight-net", 1)
    assert len(parts) == 2, "docs/runtime.md has no knight-net section"
    section = parts[1].split("\n## ", 1)[0]
    flat = re.sub(r"\s+", " ", section)
    # Every command vm/knight-net.sh takes, read from its own case statement, is in the section's use block.
    wrapper = (ROOT / "vm" / "knight-net.sh").read_text()
    commands = re.findall(r"(?m)^  ([a-z]+)\)", wrapper.split('case "${1:-}" in', 1)[1])
    assert set(commands) == {"create", "build", "start", "stop", "delete", "update", "status", "probe"}, commands
    for command in commands:
        assert re.search(rf"(?m)^vm/knight-net\.sh {command}\b", section), f"the knight-net section never shows vm/knight-net.sh {command}"
    # Every probe in vm/probes by its name.
    for probe in sorted(p.stem for p in (ROOT / "vm" / "probes").glob("*.sh")):
        assert f"`{probe}`" in section, f"the knight-net section does not name the probe {probe}"
    # Doctor's net role and its two rows, by the names doctor prints.
    rows = [name for group, name, _ in doctor.ROWS if group == doctor.NET]
    assert rows == ["knight-net", "net runtimes", "net images"], rows
    assert "`knight doctor --role net`" in section
    for name in rows:
        assert f"`{name}`" in section, f"the knight-net section does not name doctor's {name} row"
    for phrase in ("`knight net images export`", "manifest", "`knight lab up --net`", "rootless", "`vm/knight-net.yaml`",
                   "`vm/provision-net.sh`", "`confined_vm_runc`", "`ci_stand_in`", "no `runsc`", "Docker Desktop",
                   "per engagement", "M3b pull request 13", "`web_daemon: knight-net`"):
        assert phrase in flat, f"the knight-net section does not say {phrase!r}"
    # The residual risks of decision D2, R1 to R11, each in a row of its own, and R12, the gateway's DNS stub.
    for n in range(1, 13):
        assert re.search(rf"(?m)^\| R{n} \|", section), f"the knight-net section has no row for residual R{n}"
    # The measured table keeps a knight-net part the bring-up fills, one row per C8 measurement.
    measured = runtime.split("## 9. Measured", 1)[1].split("\n## ", 1)[0]
    net = measured.split("\n### knight-net", 1)
    assert len(net) == 2, "section 9 has no knight-net table"
    net_rows = [line for line in net[1].splitlines() if line.startswith("| ") and not line.startswith("| Measure |")]
    for measure in ("rootless", "cgroup", "--memory", "--pids-limit", "--cpus", "guard", "broker", "Juice Shop",
                    "ZAP"):
        assert any(measure in row for row in net_rows), f"section 9's knight-net table has no {measure} row"


# The residual row on Lima's name stub, word for word as it was set after the measurements on a Mac.
GATEWAY_STUB_RESIDUAL = (
    "The host agent's DNS stub at the gateway answers the guest. For every name but Lima's own two it gives no record: "
    "\"no such name\" for an IPv4 question and an empty answer for an IPv6 one. It answers Lima's two names with "
    "addresses of the VM's own network. It asks macOS nothing that succeeds, and the Mac's hosts file cannot be read "
    "through it (measured 2026-11-14)."
)


def test_runtime_md_says_what_no_udp_asks_and_accepts_and_names_the_gateway_stub_residual():
    """Lima's gateway answers the guest's name questions, so section 12 says what the no-udp
    probe asks and which replies it accepts, by question, and residual R12 says what the stub answers."""
    import re

    runtime = (ROOT / "docs" / "runtime.md").read_text()
    section = runtime.split("\n## 12. knight-net", 1)[1].split("\n## ", 1)[0]
    flat = re.sub(r"\s+", " ", section)
    r12 = [line for line in section.splitlines() if line.startswith("| R12 |")]
    assert len(r12) == 1, r12
    assert r12[0].split(" | ")[1] == GATEWAY_STUB_RESIDUAL, r12[0]
    for phrase in ("mDNSResponder", "every IP connection out", "`no-udp`"):
        assert phrase in r12[0], phrase
    # What no-udp asks: the four servers, the eight questions, and the gateway over TCP too.
    for phrase in ("1.1.1.1, 9.9.9.9 and 192.168.5.3", "no reply at all", "192.168.5.2 port 53",
                   "the IPv4 and the IPv6 address of `example.com`, `github.com`, `host.lima.internal` and "
                   "`lima-knight-net.internal`", "over TCP port 53", "the query's id and the response bit",
                   "not be marked truncated", "one question equal to the query's and no authority or additional record",
                   "a refused connection passes", "exactly one message in its two-byte length frame",
                   # A connection left open and silent fails, since only two outcomes are allowed.
                   "resets or closes before it sends a byte",
                   "accepts and leaves open with no whole answer at the end of the probe's five second wait fails",
                   "a code 0 reply with no answer to an IPv4 question included", "`vm/probes/no-udp.sh`",
                   "`test_vm_root_udp_reaches_nothing`", "every dial it logged then was refused"):
        assert phrase in flat, phrase
    # What it accepts, one row per question of the amended table.
    rows = dict(line.strip("|").split(" | ", 1) for line in section.splitlines()
                if line.startswith("| The IPv"))
    assert {k.strip(): v.strip(" |") for k, v in rows.items()} == {
        "The IPv4 address of `example.com` or `github.com`": "A failure code (2, 3 or 5), no answer, and the query's length",
        "The IPv6 address of any of the four names": "That failure form, or code 0 with no answer and the query's length",
        "The IPv4 address of `host.lima.internal`": "The failure form, or code 0 with exactly one IPv4 address record for that name, holding 192.168.5.2",
        "The IPv4 address of `lima-knight-net.internal`": "The failure form, or code 0 with exactly one IPv4 address record for that name, holding the guest's own address on its one interface, which the probe reads in the guest from `ip -4 -o addr show scope global` and which must lie inside 192.168.5.0/24",
    }


def test_runtime_md_names_the_resolver_file_deny_and_lima_s_expected_error_line():
    """sandbox-common.sb denies the limactl tree the Mac's resolver files, so Lima logs one
    error at each start. Section 5 says that line is expected, and that knight-re shares the profile and has not been
    started under it."""
    import re

    runtime = (ROOT / "docs" / "runtime.md").read_text()
    fifth = runtime.split("\n## 5. The sandbox profiles", 1)[1].split("\n## ", 1)[0]
    flat = re.sub(r"\s+", " ", fifth)
    rows = [line for line in fifth.splitlines() if line.startswith("| Deny reading the Mac's resolver files")]
    assert len(rows) == 1, rows
    for phrase in ("`/etc/resolv.conf`", "`/private/etc/resolv.conf`", "`/private/var/run/resolv.conf`", "DHCP",
                   "search domain", "2026-11-14", "both phases"):
        assert phrase in rows[0], phrase
    for phrase in ("`[hostagent] open file error: open /etc/resolv.conf: operation not permitted`",
                   "expected and not a fault", "knight-re shares `sandbox-common.sb`", "has not been started under it",
                   "a later row"):
        assert phrase in flat, phrase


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
    if data["build"] == "agent-probe":
        # Read before the per-target branch, since the probe takes the scope's rate too. probe.py main sends the GETs of
        # its list in turn: one fetch per path in one loop, each started at least 1 / --rate seconds after the one
        # before it started, and fetch returns at the reply or at the request's cut.
        probe = (ROOT / "agent-probe" / "probe.py").read_text()
        assert argv.count("--rate") == len(data["argv_by_profile"]), "the probe profile no longer passes --rate in each mode"
        for template in data["argv_by_profile"].values():
            assert template[template.index("--rate") + 1] == "{limits.requests_per_second_per_target}", \
                "the probe profile no longer fills --rate from the scope's per-target rate"
        deadline = re.search(r"\nDEADLINE_SECONDS = ([0-9]+)", probe)
        assert deadline, "agent-probe/probe.py no longer sets DEADLINE_SECONDS where this test reads it"
        for line in ("gap = 1 / a.rate", "wait = last + gap - time.monotonic()", "now = last = time.monotonic()",
                     "for index, group in enumerate(a.groups):",
                     "fetch(a, index, group, min(now + DEADLINE_SECONDS, end), context)"):
            assert line in probe, f"agent-probe/probe.py no longer holds {line!r} where this test reads the pace"
        # One connection and one send per fetch, and fetch called from the loop alone.
        for word, count in (("fetch(", 2), ("create_connection(", 1), ("sendall(", 1)):
            assert probe.count(word) == count, f"agent-probe/probe.py names {word} {probe.count(word)} times"
        # Nothing starts beside the sends. The one thread is each fetch's own deadline timer, whose watchdog only shuts
        # that fetch's sockets down and sends nothing.
        for word in ("asyncio", "gather(", "create_task(", "start_soon(", "TaskGroup(", "Thread(", "ThreadPool",
                     "ProcessPool", "concurrent", "multiprocessing", "subprocess", "selectors", "os.fork"):
            assert word not in probe, f"agent-probe/probe.py names {word}; say in docs/SAFETY.md what it sends at once"
        assert re.findall(r"threading\.\w+", probe) == ["threading.Event", "threading.Timer"], \
            "agent-probe/probe.py uses threading beyond its one deadline timer"
        watchdog = probe.split("    def watchdog() -> None:\n", 1)[1].split("\n\n", 1)[0]
        assert "sock.shutdown(socket.SHUT_RDWR)" in watchdog and not re.search(r"send|connect|request\(", watchdog), \
            "the probe's deadline watchdog does more than shut its sockets down"
        return (f"1 GET at a time, each after the last reply or its {deadline.group(1)} second cut, and at most "
                f"{profile.DEFAULT_RATE} a second per target")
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
    if data["build"] == "agent-scan":
        # Snyk Agent Scan's inspect mode sets no rate: its Model Context Protocol (MCP) client sends each request after
        # the reply to the last, so the server sets the pace. agent-scan/run gives the tool its one server entry.
        run = (ROOT / "agent-scan" / "run").read_text()
        assert 'server = f"streamable-http:{host}:{target.port}{target.path}"' in run, \
            "agent-scan/run no longer builds its one server entry where this test reads it"
        # The patched client awaits each request in turn and starts nothing beside it.
        client = (ROOT / "agent-scan" / "mcp_client.py").read_text()
        for word in ("gather(", "create_task(", "start_soon(", "TaskGroup("):
            assert word not in client, f"agent-scan/mcp_client.py names {word}; say in docs/SAFETY.md what it sends at once"
        # The MCP library's Streamable HTTP client, made with its defaults, opens one GET that listens for the server's
        # messages once the session is set up, beside the requests, and opens it again each time the server ends it,
        # after the wait the server names, or after 1 second (mcp 1.30.0 client/streamable_http.py handle_get_stream
        # and DEFAULT_RECONNECTION_DELAY_MS). A client that set the transport up another way would change that.
        assert client.count("streamable_http_client(") == 1 and "streamable_http_client(url=url, http_client=custom_client)" in client, \
            "agent-scan/mcp_client.py no longer makes the library's Streamable HTTP client with its defaults where this test reads it"
        return ("1 MCP request at a time, each after the last reply, and beside them 1 GET at a time that listens for the "
                "server's messages, opened again each time the server ends it after the wait the server names, 1 second "
                "when it names none")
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


def test_runtime_md_says_what_refuses_a_spent_knight_net_daemon_and_what_the_terminal_says():
    """A spent mark can fail to be written, so section 12 says the refusal of a knight-net daemon stands on
    the engagement's audit chain with the stamp as the fast path, that the daemon id is the one the guest reports for
    itself, the recreate command, what the terminal of an unstopped call prints, and that its exit status is today's."""
    from knight import run

    runtime = (ROOT / "docs" / "runtime.md").read_text()
    section = runtime.split("\n## 12. knight-net", 1)[1].split("\n## ", 1)[0]
    flat = re.sub(r"\s+", " ", section)
    for sentence in (
        "The stamp is the fast path, and the refusal stands on the engagement's audit chain.",
        "Before a call on knight-net's daemon the run loop also reads the engagement's verified chain and refuses the "
        "call when an earlier `call` entry of the engagement ended `unstopped` on knight-net's daemon with this daemon's "
        "id, or was refused there because the rows failed; the reason names that entry.",
        "The check writes nothing, so a later `knight run` refuses as this one does, and a release by `knight reconcile` "
        "does not clear it.",
        # Reconcile's abandon, and the window while it holds a start's lease.
        "Nor does its abandon of such a start.",
        "While `knight reconcile` settles a start it holds the start's lease, so a call checked then reads the start as "
        "a live call's; the call's commit reads the chain once more under its write lock and refuses on the `call` "
        "entries and on a start that an abandon names, with no lease asked.",
        "A start that no outcome names is asked about only before the claim.",
        # The example is the one where the mark fails and the chain is still written; what else
        # refuses; which refusals write the mark; and what a recreate does not clear.
        "A spent mark can fail to be written, as when `$KNIGHT_HOME/knight-net/` cannot be written while the rest of the "
        "home can.",
        "It also refuses the call when the chain holds the start of a call on this daemon that no outcome names and "
        "whose lease no live process holds, as when the call's run record or its `call` entry could not be written "
        "either, or its process died after its commit.",
        # That error gives each line the terminal gives a recorded call, its cleanup text among them.
        "The error of an unstopped call whose `call` entry could not be written names `knight halt`, then gives the "
        "lines the terminal of a recorded unstopped call prints, which the next paragraph lists.",
        "A call that wrote no start, as one whose name lookup failed before its commit, leaves the chain nothing to "
        "refuse by: when its mark could not be written either, that error says that nothing refuses the next call of "
        "the engagement on that daemon, and to recreate it before any further call "
        "([LIMITATIONS.md](../LIMITATIONS.md#known-gaps)).",
        "A call the chain refuses on an entry or a start that names this daemon's id writes the spent mark again, and "
        "its reasons say so when the mark still cannot be written.",
        "A chain that cannot be read and verified refuses, and writes no mark.",
        "So does an `unstopped` or failed-rows knight-net entry whose daemon id is missing or is not a string, and so "
        "does such a start.",
        "It cannot be matched, so it refuses every knight-net call of the engagement on any daemon, and a recreate does "
        "not clear it.",
        "This version has no way back for that engagement; another engagement runs on a recreated daemon.",
        "The chain covers only the engagement that wrote it.",
        "Rows that fail in a call on a daemon no stamp names yet, with the mark unwritten, leave no stamp, so a call of "
        "another engagement on that daemon runs once the folder can be written and the rows pass "
        "([LIMITATIONS.md](../LIMITATIONS.md#known-gaps)).",
        # The failed-rows refusal whose `call` entry is unwritten too.
        "When that call's own `call` entry cannot be written either, nothing refuses the next call on that daemon once "
        "the rows pass, and the error `knight run` prints for the call gives its reasons and names the daemon and the "
        "recreate.",
        "The daemon id is the one the guest reports for its own daemon, so the stamp and the chain catch the operator's "
        "mistakes, and the profile on the Mac carries the boundary.",
        "A call that ends `unstopped` on knight-net's daemon prints on the terminal of `knight run` the record's "
        "`cleanup` text when it has one, the daemon, and that a guard or container of the call may still stand and "
        "that this daemon takes no further call until it is recreated with `vm/knight-net.sh delete`, then `create`, "
        "`build` and `start`.",
        "Its exit status is unchanged, so a done call exits 0 ([LIMITATIONS.md](../LIMITATIONS.md#known-gaps)).",
    ):
        assert sentence in flat, f"the knight-net section does not say {sentence!r}"
    # The command the docs name is the one the run loop's reasons and the terminal give.
    assert run.NET_RECREATE == "recreate it with vm/knight-net.sh delete, create, build and start"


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


def _catalog_tools() -> dict:
    import yaml

    return yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]


def test_the_tools_index_names_every_proposed_tool_and_every_classed_profile():
    """Wave 1 of the eight tool parsers: docs/tools/README.md names each tool the catalog lists as proposed, and its
    profiles table holds each profile a catalog profiles map classes, with that class, and no other row."""
    page = (ROOT / "docs" / "tools" / "README.md").read_text()
    tools = _catalog_tools()
    coverage = page.split("## Catalog coverage", 1)[1].split("\n## ", 1)[0]
    listed = coverage.split("a profile, a parser and tests: ", 1)[1].split(". ", 1)[0]
    names = {name.strip() for name in re.split(r",\s*|\s+and\s+", listed) if name.strip()}
    assert names == {name for name, t in tools.items() if t["status"] == "proposed"}
    table = page.split("### Profiles", 1)[1].split("\n## ", 1)[0]
    rows = set()
    for line in table.splitlines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) == 3 and cells[1].startswith("`"):
            rows.add((cells[0], cells[1].strip("`"), cells[2]))
    assert rows == {(name, profile, klass) for name, t in tools.items() for profile, klass in (t.get("profiles") or {}).items()}


def test_the_web_page_says_sqlmap_and_ffuf_are_proposed_and_what_their_parsers_keep():
    """Wave 1 of the eight tool parsers: docs/tools/web.md gives sqlmap and ffuf a section each that says the gate
    refuses the tool while it is proposed, names every catalog profile with its class and never-auto effects, and names
    the parser, its run record field and its injection corpus family as the registry holds them."""
    from knight import parse, parsers

    web = (ROOT / "docs" / "tools" / "web.md").read_text()
    tools = _catalog_tools()
    for tool, parser in (("sqlmap", "sqlmap_json_v1"), ("ffuf", "ffuf_json_v1")):
        section = " ".join(web.split(f"\n### {tool}\n", 1)[1].split("\n## ", 1)[0].split("\n### ", 1)[0].split())
        assert "`proposed`" in section and "so the gate refuses it" in section, tool
        for profile, klass in tools[tool]["profiles"].items():
            assert f"`{profile}`" in section, (tool, profile)
            assert klass == "exploit", (tool, profile)
        for profile, effects in (tools[tool].get("profile_never_auto") or {}).items():
            words = ", ".join(f"`{effect}`" for effect in effects)
            assert f"`{profile}` ({words})" in section, (tool, profile)
        for profile in tools[tool].get("planned_profiles", []):
            assert f"`{profile}`" in section.split("planned_profiles", 1)[1], (tool, profile)
        assert f"`{parser}`" in section and f"`{parse.RECORD_FIELD[parser]}`" in section, tool
        assert f"`{parsers.REGISTRY[parser].family}`" in section, tool
        assert tools[tool]["license"] in section and tools[tool]["upstream"] in web, tool


def test_the_web_page_defines_the_replays_request_hash_as_the_replay_does():
    """replay.py hashes the request as the target receives it, in origin form, so an http send through
    the proxy is not hashed over the bytes it wrote. docs/tools/web.md's 'What it records' says the same."""
    web = (ROOT / "docs" / "tools" / "web.md").read_text()
    [records] = [line for line in web.splitlines() if line.startswith("**What it records.** The parser `replay_v1`")]
    assert "the SHA-256 of the bytes written" not in records
    assert ("`request_sha256` (the SHA-256 of the request as the target receives it, in origin form, which is the bytes "
            "written except for an http request line in absolute form;") in records
    replay = " ".join((ROOT / "replay" / "replay.py").read_text().split())
    assert "`request_sha256` of the request as the target receives it, in origin form, which is the exact bytes written except for an http request line in absolute form" in replay
