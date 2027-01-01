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
    assert "Notice (2026-10-31)" in notice and "plan file" in notice and "decision 0022" in notice
    later = notice.split("**Notice (2026-10-31):**", 1)[1]
    assert "sealed to the engagement's key" in later and "written before Knight sealed plans" in later and "audit chain" in later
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
    assert "never values" not in loot and "kept as found" in loot and "docs/engineering/known-gaps.md" in loot, loot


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
    """The plan hash excludes `sha256` and `recorded`, the reader refuses in the order records.py keeps, a
    borrowed name unwraps a key and is refused, and planning refuses claimed work before it writes anything."""
    decides = (ROOT / "docs" / "how-knight-decides.md").read_text()
    limits = (ROOT / "docs/engineering/known-gaps.md").read_text()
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
    # Fourteen sets: seven plan exploit-class calls, all-1 among them, web-2 and web-3 sign in, and five plan calls that need no
    # signature. The three pages said no set plans one, which stopped being true when the set ai-2 joined. Failed before for all three.
    from knight import rules

    assert set(rules.RULE_SETS) == {"web-1", "web-2", "web-3", "ai-1", "ai-2", "all-1", "mcp-1", "re-1", "re-2", "verify-ai-1", "emulate-1", "actor-1", "infra-1", "infra-2"}
    for page in (ROOT / "docs" / "what-runs-today.md", ROOT / "docs" / "threat-model.md", ROOT / "docs" / "tools" / "README.md"):
        text = page.read_text()
        assert "Today the only planner rule set" not in text, page
        assert "no planner rule set plans an exploit-class call" not in text, page
        assert "Rule sets `web-1`, `ai-1` and `mcp-1` plan recon, the crawl and scan-class calls. `ai-2`, under a scope with a `steer` menu, and `verify-ai-1` also plan exploit-class work" in text, page
        assert "`emulate-1`, `actor-1`, `infra-1` and `infra-2` also plan exploit-class calls, and each such call needs a signed approval, its own or a plan batch's." in text, page
        assert "yet is not signed-only" not in text, page
        assert "`web-2` also plans a read with two test accounts, and `web-3` a signed-in flow with one step left out: both sign in" in text, page
        assert "`re-1` and `re-2` plan analyze-class calls alone, on the artifacts a scope lists, and their tools run on `knight-re` alone" in text, page
        assert "`all-1` plans the work of all of these but `verify-ai-1`, `re-1`, `re-2`, `infra-1`, `infra-2`, `emulate-1` and `actor-1` together, and eight more tools. The calls of five are recon or scan class: ZAP's `baseline`, the static API map, nuclei's `detect`, the four mcp-fuzz checks" in text, page
        assert "are exploit class work that can change data, so each such call needs a signed approval, its own or a plan batch's" in text, page
    # The new set's own bullet names each of its rules, and the set a plan uses when none is named.
    from knight.rules import all_1, listed, ports

    (bullet,) = [line for line in decides.splitlines() if line.startswith("- **Rule set `all-1`.**")]
    own = {*(row.rule for row in all_1.ROWS), *(row.rule for row in listed.ATTACKS), listed.API_RULE, ports.LOOK_RULE, ports.EVERY_RULE}
    assert len(own) == 14 and "adds fourteen rules of its own" in bullet and all(f"`{rule}`" in bullet for rule in own)
    assert f"at most {ports.SET_PORTS} ports of a target for one set" in bullet and f"more than {ports.MAX_NAMED:,} ports" in bullet
    assert f"failure cap of {all_1.FAILURE_CAP}" in bullet
    assert f"`{rules.DEFAULT}` stays the set `knight plan` uses when no `--rules` is given" in bullet
    assert "`knight plan --rules <id>`" in decides
    assert "always plans with it" not in decides and "this version holds one set" not in decides
    assert "knight plan --rules" not in arch and "`--rules`" not in arch
    # The advisor refusal under every set but web-1 is on the path that makes a plan; the dry run asks no advisor under any set.
    assert "`knight plan` refuses to make a plan while `[advisor]`" in decides
    assert "`knight plan --dry-run` asks no advisor under any set" in decides
    assert "`knight plan` refuses while `[advisor]`" not in decides


def test_the_page_of_who_decides_counts_and_names_every_rule_set_the_registry_holds():
    """The page said six sets when re-2 made them seven, and nothing held it. Each set has a bullet of its own too, but for
    ai-2, whose one rule docs/scope.md describes with the menu it reads."""
    from knight import rules

    text = (ROOT / "docs" / "how-knight-decides.md").read_text(encoding="utf-8")
    [said] = re.findall(r"this version holds (\w+) sets, (.+?), and `knight plan` plans with", text)
    named = re.findall(r"`([a-z0-9-]+)`", said[1])
    assert sorted(named) == sorted(rules.RULE_SETS), named
    words = ("zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve", "thirteen", "fourteen")
    assert said[0] == words[len(rules.RULE_SETS)], said[0]
    bullets = [line for line in text.splitlines() if re.match(r"- \*\*(Rules?|Rule set) `", line)]
    assert not [name for name in rules.RULE_SETS if name != "ai-2" and not any(f"`{name}`" in line.split("**")[1] for line in bullets)]
    # What a plan holds of the knowledge base: null under every set but the one that reads it.
    from knight import plan

    for page in (text, (ROOT / "docs" / "engineering" / "known-gaps.md").read_text(encoding="utf-8")):
        assert f"under every rule set but `{plan.KB_RULES}`" in page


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
    assert not re.search(r"(?i)\bthe wrapper\b", runtime), "docs/runtime.md says the wrapper where it means sandbox/vm/knight-re.sh"
    assert "the VM wrapper (`sandbox/vm/knight-re.sh`" in runtime and "in-image wrapper" in runtime
    seventh = runtime.split("## 7. Operator rules", 1)[1].split("\n## ", 1)[0]
    assert "preload" not in seventh and "knight tools bake" not in seventh
    # docs/tools/scout.md: the builder raise names every place a Go release lives, and the output paragraph says frames
    # arrive as the capture reads them.
    scout = (ROOT / "docs" / "tools" / "scout.md").read_text()
    builder = next(line for line in scout.splitlines() if line.startswith("- **The wrapper's Go builder.**"))
    for phrase in ("`go-version`", "`sandbox/wrapper/go.mod`", "`tests/fixtures/binding/exec_sha256.json`", "`knight tools scan`"):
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
    for phrase in ("`containers/naabu/Dockerfile`", "`containers/nmap/Dockerfile`", "`tests/live/images/wrapper-probe/Dockerfile`",
                   "`tests/test_images.py`", "`go-version`", "`sandbox/wrapper/go.mod`", "`tests/fixtures/binding/exec_sha256.json`",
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


def test_decision_0020_records_knight_nets_route_off_the_lab_through_the_net_relay():
    """Point 6 of decision 0020 records the route off the lab for knight-net, built in that
    pull request. The sandbox cannot name an address, so the limit to one address is
    the net relay, a process outside the VM and its sandbox reached through one static loopback allow in a profile of
    knight-net's own; the turn in the guest is the inner layer and fails closed when removed; off-lab calls are IPv4
    only, with no out-of-band callback, one at a time. The amendment of 2026-11-07 and the Context's guest firewall
    line stay word for word, the alternatives name what a test excluded, and runtime.md says how a call on
    knight-net goes off the lab, what is still refused for the one call, and residual R3 as it now stands."""
    folder = ROOT / "docs" / "decisions"
    text = (folder / "0020-knight-re-confined-vm.md").read_text()
    point = re.sub(r"\s+", " ", text.split("\n6. **", 1)[1].split("\n7. **", 1)[0])
    assert KNIGHT_NET_AMENDMENT in point, "point 6 no longer carries the knight-net amendment word for word"
    start = "The route off the lab for `knight-net`."
    assert point.count(start) == 1, "point 6 does not record knight-net's route off the lab once"
    route = point.split(start, 1)[1]
    assert "not yet built" not in route and "has no route off the lab" not in route
    # Doctor's relay row and the live test are in the same pull request, not later commits.
    assert "later commits" not in route
    for phrase in ("Built in M3b pull request 13: the relay and its profile, knight-net's run profile, the turn, the run loop's use of them, "
                   "doctor's relay row and the live test on the Mac",
                   "macOS 27.0.1", "refuses a literal address in a network rule", "only `*` or `localhost` may stand as the host",
                   "the sandbox can never name a target", "outside the VM and its sandbox", "the net relay",
                   "as the operator's user", "listens on `127.0.0.1` at one fixed port, 60023",
                   "dials only the call's approved IPv4 address and port", "parses nothing",
                   "exits when its parent's pipe closes",
                   "Its listen on `127.0.0.1` alone is held by the relay's own code, not by its sandbox profile",
                   "the relay refuses any other listen address before it binds", "`sandbox/vm/sandbox-net-run.sb`", "TCP to `localhost:60023`",
                   "`knight-re`'s profile does not change", "the turn", "one named chain on `OUTPUT`",
                   "the host alias `192.168.5.2`", "the inner layer, not the boundary", "the call fails closed",
                   "reaches only the approved address", "IPv4 only", "no out-of-band callback",
                   "one at a time", "on any Mac address", "two escape hunts on `knight-net`", "no open high finding",
                   "decision 0023's notes of 2026-12-20 and 2026-12-21"):
        assert phrase in route, f"point 6's route off the lab does not say {phrase!r}"
    # The Context's reason, which the turn being only the inner layer rests on, is unchanged.
    assert "\n- A guest firewall does not hold, because VM root removes it.\n" in text
    alternatives = re.sub(r"\s+", " ", text.split("\n## Alternatives considered\n", 1)[1].split("\n## ", 1)[0])
    for phrase in ("A literal address in `knight-net`'s run profile, or a pf anchor per call", "held by pf alone",
                   "would no longer hold the host agent"):
        assert phrase in alternatives, f"the alternatives do not say {phrase!r}"
    # runtime.md says what a call off the lab on knight-net does now, and no longer that it is refused for the run.
    runtime = re.sub(r"\s+", " ", (ROOT / "docs" / "runtime.md").read_text())
    checks = runtime.split("### What a knight-net call checks", 1)[1].split("###", 1)[0]
    assert "no route off the lab" not in checks and "decided and not built" not in checks
    for phrase in ("A knight-net call whose network is not `knight-lab` goes out through the net relay and the turn",
                   "[decision 0020](decisions/0020-knight-re-confined-vm.md), point 6",
                   "[decision 0023](decisions/0023-network-modes.md), note of 2026-12-21",
                   "refused for the one call, as policy, and the run goes on", "any call off macOS", "an IPv6 target",
                   "an OAST scan", "a profile that names no `egress_port`", "as `infra_transient`, which no run credential counts",
                   "run one at a time", "listening on `127.0.0.1:60023`", "dialling only the call's approved address and port",
                   "names the relay's pid and start time", "the relay closes first, under the call's hard deadline, and then the turn is removed, before the call is recorded",
                   "A relay that ended before the call did fails the call, `infra_transient`", "the record's `net_relay`",
                   "connections the relay refused over its cap and dials that failed are counted apart and said in `dropped`",
                   "waits for each relay it signalled to exit, and one that has not is in the halt's `incomplete`",
                   "pins the lab subnets knight-net's daemon reports", "a call on knight-net whose daemon reports others is refused",
                   "A halt that lands while an off-lab call prepares stops it before any relay or turn",
                   "A timer armed at the relay's ready line kills the relay at the call's hard deadline",
                   "the relay also holds the deadline itself on the wall clock",
                   "a call whose route expired fails, since what its tool met after the deadline was a closed port",
                   "a relay whose start time cannot be read is asked of the kernel, never read as gone",
                   "an interrupted wrapper is killed with every process it started",
                   "Every knight-net spend marks its generation too",
                   "the spend is marked before the route opens",
                   "The spend is asked again at the commit and before the relay starts, and a call is never refused by its own mark",
                   "An exploit class call opens its route only while no other call of the engagement runs on knight-net",
                   "no off-lab route of any class opens while a call of the engagement that carries a password or a tool key runs on knight-net",
                   "asked again under the chain's write lock once the marks are written",
                   "a start that cannot say whether it carried one counts as carrying one",
                   "an unanswered start blocks only the knight-net it ran on: one that names another generation blocks nothing",
                   "a start on a knight-net with no generation file says so and blocks nothing",
                   "no off-lab route opens on a knight-net with no generation",
                   "the tool's output is kept as sealed evidence, never parsed",
                   "a call that carried a password or a tool key, a model pipe's stream and a framed call's members keep nothing",
                   "Any off-lab route marks the generation touched, and a call that carries a password or a tool key refuses on a touched generation",
                   "a run stop, a lane stop or a hold stops the call before its route opens, and a lane stop or a revoked proof ends its calls' relays",
                   "A hold that lands while the route opens or once it is open hands the call back only when its route was confirmed closed, nothing was spent and the relay counted nothing",
                   "A stop that lands while the route opens keeps its own words and class",
                   "A relay a signal ended says `ended: signalled`, and the call fails unless a stop the run loop files ended it: the engagement's halt, this lane's stop, or the run's kill",
                   "pinned once per generation in each Knight home and never again", "127.0.0.1 is tested with a bind, never a connect",
                   "An IPv4 call to a lab name does not read the pin: it is lab by its name and goes only onto the internal knight-lab network",
                   "a generation file that is there and cannot be read refuses",
                   "A turn past its time is killed with every process it started and counted as possibly left",
                   "marks the call `unstopped`", "refuses the call before its claim", "never signals a pid",
                   "An exploit class call off the lab marks the daemon spent",
                   "also signals every relay the port's holders prove", "the Mac-side generation `sandbox/vm/knight-net.sh create` writes",
                   "whatever id the guest's daemon reports", "a knight-net with no generation runs no call off the lab",
                   # The marks beside the generation, the binding, the route lock, the
                   # relay's command first, the address asked again, a road that failed, and the halt's port read.
                   "The generation's spent, touched and engagement marks are kept beside it in `~/.knight/knight-net/`, whatever `KNIGHT_HOME` names",
                   "a mark an older Knight wrote under one home still refuses there",
                   "The first engagement a generation serves is bound to it, asked before the daemon's stamp",
                   "`knight lab up --net` refuses to pin a generation an off-lab route already touched or spent",
                   "A route takes knight-net's one route lock", "so a relay that could never start spends nothing",
                   "The relay asks again, before its dials", "A finished call whose relay carried no connection at all fails",
                   "the port's first read runs beside the halt's sweeps, the catch-up sweep included", "a relay it ends may be another engagement's", "a knight-net created before its generation was written must be deleted and created again before its next call off the lab"):
        assert phrase in checks, f"runtime.md's knight-net checks do not say {phrase!r}"
    r3 = next(line for line in (ROOT / "docs" / "runtime.md").read_text().splitlines() if line.startswith("| R3 |"))
    assert "before it, no route off the lab" not in r3 and "plans" not in r3
    for phrase in ("VM root can send anything over TCP to the approved address and port", "any process on the Mac",
                   "listens on 127.0.0.1 alone", "one call at a time", "on a halt"):
        assert phrase in r3, f"R3 does not say {phrase!r}"
    # Decision 0020's recreate rule names how a call now reaches off the lab and that the daemon is then marked spent.
    from knight import run

    recreate = point.split("The recreate rule for `knight-net`", 1)[1].split("The daemon in `knight-net`", 1)[0]
    assert "which no call can reach before M3b pull request 13" not in recreate
    # Marked before the route opens, never at the relay's end.
    for phrase in ("which a call reaches only through the net relay of M3b pull request 13",
                   "marks the daemon and its generation spent before an exploit class call's route opens", "`run.SPENT_OFF_LAB`"):
        assert phrase in recreate, phrase
    assert "{engagement}" in run.SPENT_OFF_LAB


def test_adr_0023_names_the_oast_listener_as_a_second_guard_address_never_a_target():
    """Decision 0023 gains an out-of-band application security testing (OAST) ingress note - a
    Knight-run callback listener on the lab network inside knight-net, a second guard address the gate opens alongside
    the one approved target and proves is Knight's own by its recorded address, never itself a scan target, never carrying
    a finding; in this milestone the listener shares the lab network and a network of its own is a later slice."""
    text = (ROOT / "docs" / "decisions" / "0023-network-modes.md").read_text()
    note = next((line for line in text.splitlines() if line.startswith("- Note, 2026-11-28:")), None)
    assert note is not None, "ADR 0023 has no 2026-11-28 OAST note"
    for phrase in ("out-of-band application security testing (OAST)", "callback listener", "the lab network inside `knight-net`",
                   "second guard address", "the one approved target", "by its recorded address", "never a scan target",
                   "never carries a finding", "the token of the call that reached it",
                   "In this milestone the listener shares the lab network (`knight-lab`)",
                   "a callback network of the listener's own is a later slice"):
        assert phrase in note, f"the OAST note does not say {phrase!r}"


def test_adr_0023_says_no_public_oast_ingress_in_this_version():
    """Owner decision D5: decision 0023's OAST note says there is no public OAST ingress in this
    version - a blind class against a signed scope off the lab is not tested, which the report's untested rows do not
    yet say, and the image's checks and the gate between them refuse any callback address that is not the pinned
    lab-network listener, the gate alone proving it is Knight's recorded listener."""
    text = (ROOT / "docs" / "decisions" / "0023-network-modes.md").read_text()
    note = next((line for line in text.splitlines() if line.startswith("- Note, 2026-11-28:")), None)
    assert note is not None, "ADR 0023 has no 2026-11-28 OAST note"
    for phrase in ("no public OAST ingress in this version", "untested rows",
                   "refuse any callback address that is not the pinned lab-network listener",
                   "do not yet say so with that reason", "the gate alone proves the address is Knight's recorded listener",
                   "no interactsh server reachable off the lab", "pull request 13"):
        assert phrase in note, f"the OAST note does not say {phrase!r}"


def test_adr_0023_keeps_the_oast_listener_in_two_homes_held_identical():
    """Decision 0023 records that the callback listener stays in two homes - the canonical root `containers/oast/`
    module tested in isolation, and the deployed `lab/oast/` copy held byte-for-byte identical by an identity test - with no
    consolidation in this slice, so the duplication reads as intended, not drift."""
    text = (ROOT / "docs" / "decisions" / "0023-network-modes.md").read_text()
    note = next((line for line in text.splitlines() if line.startswith("- Note, 2026-11-28:") and "two homes" in line), None)
    assert note is not None, "ADR 0023 has no 2026-11-28 two-homes note"
    for phrase in ("two homes", "`containers/oast/`", "`tests/test_oast.py`", "`lab/oast/`", "byte-for-byte", "identity test",
                   "no consolidation in this slice"):
        assert phrase in note, f"the two-homes note does not say {phrase!r}"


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
    the rootless daemon's own socket holds the word docker. sandbox/vm/provision-net.sh then says so, and the use block's build
    line says it in the same words."""
    words = "build runs once per instance: sandbox/vm/knight-net.sh delete, then create"
    runtime = (ROOT / "docs" / "runtime.md").read_text()
    section = runtime.split("\n## 12. knight-net", 1)[1].split("\n## ", 1)[0]
    use = section.split("### Use", 1)[1].split("```", 2)[1]
    build = [line for line in use.splitlines() if line.startswith("sandbox/vm/knight-net.sh build ")]
    assert len(build) == 1 and words in build[0].split("#", 1)[1], build
    script = (ROOT / "sandbox/vm" / "provision-net.sh").read_text()
    message = f'echo "provision-net: this guest already holds a rootless Docker daemon; {words}" >&2'
    assert message in script, "sandbox/vm/provision-net.sh does not name a second build in the use block's words"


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
    script = (ROOT / "sandbox/vm" / "provision-net.sh").read_text().splitlines()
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
    script = (ROOT / "sandbox/vm" / "knight-net.sh").read_text()
    assert "the load needs free space there for the largest tar" in script, "sandbox/vm/knight-net.sh does not say so"
    # A bare mktemp -d on macOS takes the user's folder under /var/folders before
    # `$TMPDIR`, so the load names the folder the paragraph names in its template.
    folder = "that folder is `TMPDIR`, or `/tmp` when it is unset or empty, on the Mac as on Linux"
    assert folder in load and "`knight-net-load.` and eight random characters" in load, load
    assert '  work=$(mktemp -d "${TMPDIR:-/tmp}/knight-net-load.XXXXXXXX")\n' in script, "the load's template moved"


def test_runtime_md_no_longer_says_the_turn_is_unused():
    # The run loop runs `turn`.
    runtime = re.sub(r"\s+", " ", (ROOT / "docs" / "runtime.md").read_text())
    assert "Nothing in Knight runs `turn` yet" not in runtime
    assert "The run loop runs `turn` and `unturn` for each off-lab call (daemons.open_route and close_route)." in runtime


def test_runtime_md_names_the_net_doctor_role_and_every_wrapper_command():
    """docs/runtime.md describes knight-net beside knight-re: doctor's net role and its
    two rows, every command sandbox/vm/knight-net.sh takes and every probe it runs, the image export and load, the knight-net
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
    # Every command sandbox/vm/knight-net.sh takes, read from its own case statement, is in the section's use block.
    wrapper = (ROOT / "sandbox/vm" / "knight-net.sh").read_text()
    commands = re.findall(r"(?m)^  ([a-z]+)\)", wrapper.split('case "${1:-}" in', 1)[1])
    assert set(commands) == {"create", "build", "start", "stop", "delete", "update", "status", "probe", "turn", "unturn"}, commands
    for command in commands:
        assert re.search(rf"(?m)^sandbox/vm/knight-net\.sh {command}\b", section), f"the knight-net section never shows sandbox/vm/knight-net.sh {command}"
    # Every probe in sandbox/vm/probes by its name.
    for probe in sorted(p.stem for p in (ROOT / "sandbox/vm" / "probes").glob("*.sh")):
        assert f"`{probe}`" in section, f"the knight-net section does not name the probe {probe}"
    # Doctor's net role and its two rows, by the names doctor prints.
    rows = [name for group, name, _ in doctor.ROWS if group == doctor.NET]
    assert rows == ["knight-net", "net runtimes", "net images", "net relay"], rows
    # The net relay row, in the section's words.
    for phrase in ("runs the machine rows and the four net rows", "The `net relay` row", "port 60023",
                   "not Knight's net relay listening on 127.0.0.1 under its own profile", "`no-turn`",
                   "while no call's relay is open", "a turn left in the guest",
                   "denied `net-run.marker`", "a knight-net booted under knight-re's plain run profile fails it",
                   "held on 127.0.0.1 alone and by Knight's net relay alone",
                   "port 60023 is also probed on each of the Mac's IPv4 addresses for a listener lsof cannot see", "The Mac's IPv6 addresses are not probed",
                   "an orphan relay, whose run loop is gone, warns", "decided on knight-net's status alone"):
        assert phrase in flat, f"the knight-net section does not say {phrase!r}"
    assert "`knight doctor --role net`" in section
    for name in rows:
        assert f"`{name}`" in section, f"the knight-net section does not name doctor's {name} row"
    for phrase in ("`knight net images export`", "manifest", "`knight lab up --net`", "rootless", "`sandbox/vm/knight-net.yaml`",
                   "`sandbox/vm/provision-net.sh`", "`confined_vm_runc`", "`ci_stand_in`", "no `runsc`", "Docker Desktop",
                   "per engagement", "`web_daemon: knight-net`"):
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
                   "a code 0 reply with no answer to an IPv4 question included", "`sandbox/vm/probes/no-udp.sh`",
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

    if data.get("network") == profile.ARTIFACT_NETWORK:
        return "sends nothing"
    argv = [arg for template in data["argv_by_profile"].values() for arg in template]
    if data.get("network") == "none":
        # A profile with no network has no rate slot to fill and an estimate of 0 requests.
        assert "--rate" not in argv and set(data["estimate"]["requests_at_least"].values()) == {0}, data["id"]
        return "sends nothing"
    if data["tool"] == "nmap-scripts":
        # nmap holds its port scan to --max-rate and not its scripts, which --max-parallelism lets work at_once at a time.
        for template in data["argv_by_profile"].values():
            assert template[template.index("--max-rate") + 1] == "{limits.requests_per_second_per_target}"
            assert template[template.index("--max-parallelism") + 1] == "{inputs.at_once}"
        assert data["inputs"]["at_once"]["default"] == 1
        return f"port scan {profile.DEFAULT_RATE} a second per target; the scripts one at a time"
    if data["build"] == "agent-probe":
        # Read before the per-target branch, since the probe takes the scope's rate too. probe.py main sends the GETs of
        # its list in turn: one fetch per path in one loop, each started at least 1 / --rate seconds after the one
        # before it started, and fetch returns at the reply or at the request's cut.
        probe = (ROOT / "containers/agent-probe" / "probe.py").read_text()
        assert argv.count("--rate") == len(data["argv_by_profile"]), "the probe profile no longer passes --rate in each mode"
        for template in data["argv_by_profile"].values():
            assert template[template.index("--rate") + 1] == "{limits.requests_per_second_per_target}", \
                "the probe profile no longer fills --rate from the scope's per-target rate"
        deadline = re.search(r"\nDEADLINE_SECONDS = ([0-9]+)", probe)
        assert deadline, "containers/agent-probe/probe.py no longer sets DEADLINE_SECONDS where this test reads it"
        for line in ("gap = 1 / a.rate", "wait = last + gap - time.monotonic()", "now = last = time.monotonic()",
                     "for index, group in enumerate(a.groups):",
                     "fetch(a, index, group, min(now + DEADLINE_SECONDS, end), context)"):
            assert line in probe, f"containers/agent-probe/probe.py no longer holds {line!r} where this test reads the pace"
        # One connection and one send per fetch, and fetch called from the loop alone.
        for word, count in (("fetch(", 2), ("create_connection(", 1), ("sendall(", 1)):
            assert probe.count(word) == count, f"containers/agent-probe/probe.py names {word} {probe.count(word)} times"
        # Nothing starts beside the sends. The one thread is each fetch's own deadline timer, whose watchdog only shuts
        # that fetch's sockets down and sends nothing.
        for word in ("asyncio", "gather(", "create_task(", "start_soon(", "TaskGroup(", "Thread(", "ThreadPool",
                     "ProcessPool", "concurrent", "multiprocessing", "subprocess", "selectors", "os.fork"):
            assert word not in probe, f"containers/agent-probe/probe.py names {word}; say in docs/SAFETY.md what it sends at once"
        assert re.findall(r"threading\.\w+", probe) == ["threading.Event", "threading.Timer"], \
            "containers/agent-probe/probe.py uses threading beyond its one deadline timer"
        watchdog = probe.split("    def watchdog() -> None:\n", 1)[1].split("\n\n", 1)[0]
        assert "sock.shutdown(socket.SHUT_RDWR)" in watchdog and not re.search(r"send|connect|request\(", watchdog), \
            "the probe's deadline watchdog does more than shut its sockets down"
        return (f"1 GET at a time, each after the last reply or its {deadline.group(1)} second cut, and at most "
                f"{profile.DEFAULT_RATE} a second per target")
    if "{limits.requests_per_second_per_target}" in argv:
        text = f"{profile.DEFAULT_RATE} a second per target"
        caps = {"crawler": (ROOT / "containers/crawler" / "crawl.py", r"a\.rate = min\(a\.rate, ([0-9.]+)\)")}
        if data["build"] in caps:
            path, pattern = caps[data["build"]]
            match = re.search(pattern, path.read_text())
            assert match, f"{path.name} no longer caps the rate where this test reads it"
            text += f", capped at {float(match.group(1)):g}"
        return text
    if "{smugglex.every_ms}" in argv:
        # The run loop hands smugglex the wait between two requests: the scope's rate, shared by the calls it lets go at once.
        from knight import run

        assert run.smugglex_every(profile.DEFAULT_RATE, 1) == 1000 // profile.DEFAULT_RATE and run.smugglex_every(profile.DEFAULT_RATE, 2) == 2000 // profile.DEFAULT_RATE
        return f"{profile.DEFAULT_RATE} a second per target"
    if "{stealth.rate}" in argv:
        # The run loop hands the crawl its share of the scope's rate, and the job stops at the browser driver's own cap.
        code = (ROOT / "src" / "knight" / "run.py").read_text(encoding="utf-8")
        assert "share = rate // per_target" in code.split("def stealth_slots(", 1)[1].split("\ndef ", 1)[0], "run.stealth_slots no longer divides the rate"
        most = re.search(r"\nMAX_REQUESTS = ([0-9]+)", (ROOT / "containers/browser" / "browse.py").read_text(encoding="utf-8"))
        assert most, "containers/browser/browse.py no longer sets MAX_REQUESTS where this test reads it"
        return f"the call's share of {profile.DEFAULT_RATE} a second per target, at most {most.group(1)} requests in one job"
    if "{osint.service}" in argv:
        # A program of another maker goes at the pace of the service it asks (osint._door gives the proxy the row's interval).
        rates = {name: "{requests} every {per_seconds}".format(**row["rate"]) for name, row in entry["osint"]["services"].items() if row["listed"] == "may" and row["key"] != "required"}
        if "crtsh" not in rates:
            [each] = set(rates.values())
            return f"{each} seconds for each service".replace(" every 1 seconds ", " a second ")
        others = {rate for name, rate in rates.items() if name != "crtsh"}
        assert len(others) == 1, others
        return f"its service's own: {rates['crtsh']} seconds for crtsh, {others.pop()} for each other"
    if "{osint.interval_seconds}" in argv:
        rate = entry["osint"]["rate"]
        text = f"{rate['requests']} a second" if rate["per_seconds"] == 1 else f"{rate['requests']} every {rate['per_seconds']} seconds"
        budget = (data.get("broker") or {}).get("budget")
        if budget:
            text += f", {budget['requests']} per {budget['per_days']} days per key"
        return text
    if "--gap" in argv:
        gap = argv[argv.index("--gap") + 1]
        # A profile that sends once (replay.send, profile.validate) has no gap to state.
        if data["inputs"]["sends"]["max"] == 1:
            return "1 send"
        # The race profile sends its copies together, held to the scope's rate (run.burst_refusal).
        if profile.BURST_FLAG in argv:
            text = f"{data['inputs']['sends']['default']} copies at once, never more than the scope's per-target rate"
            # The tool reads the action's uses a second either side of the burst
            # when the finding's race row names a read, which the template passes as --uses.
            if profile.USES_FLAG in argv:
                text += ", and the two reads a second either side when the row names one"
            return text
        unit = "second" if gap == "1" else "seconds"
        return f"{data['inputs']['sends']['default']} sends, {gap} {unit} apart"
    if data["build"] == "canary":
        # containers/canary/canary_plant.py takes no rate: a plant or a remove sends one request on one connection, and its watchdog
        # ends that request at the deadline however slowly the target answers.
        tool = (ROOT / "containers/canary" / "canary_plant.py").read_text()
        # The TLS facts block every https client shares walks the leaf certificate's bytes with a loop
        # and opens nothing: it is read apart, held to name no connection, send or socket, and the rest is read as before.
        start, end = "# --- The TLS facts every https client of Knight's records", "# --- end of the TLS facts block"
        assert tool.count(start) == 1 and tool.count(end) == 1, "containers/canary/canary_plant.py no longer holds the TLS facts block once"
        before, _, rest = tool.partition(start)
        block, _, after = rest.partition(end)
        for word in ("socket.", "wrap_socket", "connect", "send(", "HTTPConnection", "request(", "putrequest(", "urlopen", "Thread"):
            assert word not in block, f"the TLS facts block names {word}; say in docs/SAFETY.md what it sends"
        tool = before + after
        deadline = re.search(r"\nDEADLINE_SECONDS = ([0-9]+)", tool)
        assert deadline, "containers/canary/canary_plant.py no longer sets DEADLINE_SECONDS where this test reads it"
        for word, count in (("HTTPConnection(", 1), ("putrequest(", 1), ("endheaders(", 1), ("getresponse(", 1), ("send(", 2)):
            assert tool.count(word) == count, f"containers/canary/canary_plant.py names {word} {tool.count(word)} times"
        for word in ("asyncio", "Thread(", "ThreadPool", "ProcessPool", "concurrent", "multiprocessing", "subprocess",
                     "selectors", "os.fork", "while ", "for attempt"):
            assert word not in tool, f"containers/canary/canary_plant.py names {word}; say in docs/SAFETY.md what it sends"
        assert re.findall(r"threading\.\w+", tool) == ["threading.Event", "threading.Timer"], \
            "containers/canary/canary_plant.py uses threading beyond its one deadline timer"
        return f"1 request, cut at {deadline.group(1)} seconds"
    if data["build"] == "agent-scan":
        # Snyk Agent Scan's inspect mode sets no rate: its Model Context Protocol (MCP) client sends each request after
        # the reply to the last, so the server sets the pace. containers/agent-scan/run gives the tool its one server entry.
        run = (ROOT / "containers/agent-scan" / "run").read_text()
        # Over http or https, the one entry for the one address.
        assert 'kind = "streamable-https" if target.scheme == "https" else "streamable-http"' in run
        assert 'server = f"{kind}:{host}:{target.port}{target.path}"' in run, \
            "containers/agent-scan/run no longer builds its one server entry where this test reads it"
        # The patched client awaits each request in turn and starts nothing beside it.
        client = (ROOT / "containers/agent-scan" / "mcp_client.py").read_text()
        for word in ("gather(", "create_task(", "start_soon(", "TaskGroup("):
            assert word not in client, f"containers/agent-scan/mcp_client.py names {word}; say in docs/SAFETY.md what it sends at once"
        # The MCP library's Streamable HTTP client, made with its defaults, opens one GET that listens for the server's
        # messages once the session is set up, beside the requests, and opens it again each time the server ends it,
        # after the wait the server names, or after 1 second (mcp 1.30.0 client/streamable_http.py handle_get_stream
        # and DEFAULT_RECONNECTION_DELAY_MS). A client that set the transport up another way would change that.
        assert client.count("streamable_http_client(") == 1 and "streamable_http_client(url=url, http_client=custom_client)" in client, \
            "containers/agent-scan/mcp_client.py no longer makes the library's Streamable HTTP client with its defaults where this test reads it"
        return ("1 MCP request at a time, each after the last reply, and beside them 1 GET at a time that listens for the "
                "server's messages, opened again each time the server ends it after the wait the server names, 1 second "
                "when it names none")
    if data["build"] == "tshark":
        # dumpcap has no flag that sends: the command line is the one that records (profile.RECORDING_ARGV).
        assert profile.records_traffic(data) and data["binary"] == profile.RECORDING_PROGRAM[0]
        return "no packet sent"
    if data["build"] == "zeek":
        # Zeek reads a stored recording on its standard input and runs with no network at all (run.call_isolation), so
        # it sends nothing.
        assert profile.reads_recording(data) and "-r" in data["argv_by_profile"]["rows"] and not data.get("egress_port")
        return "no packet sent"
    if data["build"] in ("browser", "browser-signin"):
        # browse.py keeps no rate; its handler aborts every request past its cap on one job. The signed-in browser's image
        # holds a copy of the same handler.
        match = re.search(r"\nMAX_REQUESTS = ([0-9]+)", (ROOT / "containers" / data["build"] / "browse.py").read_text())
        assert match, "browse.py no longer caps its requests where this test reads it"
        if data["catalog_profile"] == "variant":  # each run is a browse.Job of its own, with a count of its own
            return f"no rate per second, at most {match.group(1)} requests in each of its two runs"
        return f"no rate per second, at most {match.group(1)} requests a job"

    if data["build"] == "invoke-atomic":
        # run.ps1 opens one session to the one address it was given and runs the one test, then that test's cleanup, in
        # it; the profile holds the port to 22.
        entry_point = (ROOT / "containers/invoke-atomic" / "run.ps1").read_text()
        code = "\n".join(line for line in entry_point.splitlines() if not line.lstrip().startswith("#"))
        assert code.count("New-PSSession ") == 1 and code.count("Invoke-AtomicTest ") == 2, "run.ps1 no longer opens one session for one test and its cleanup"
        assert data["inputs"]["port"]["values"] == [22]
        return "1 SSH session to 1 host on port 22: one test, then its cleanup"
    if data["build"] == "caldera-import":
        # containers/caldera-import/caldera_import.py takes no rate: a call opens one connection to the one address it was given,
        # sends its one fixed POST on it and reads the one reply, all inside its deadline.
        tool = (ROOT / "containers/caldera-import" / "caldera_import.py").read_text()
        deadline = re.search(r"\nDEADLINE_SECONDS = ([0-9]+)", tool)
        assert deadline, "containers/caldera-import/caldera_import.py no longer sets DEADLINE_SECONDS where this test reads it"
        assert "POST /api/v2/operations/{a['operation']}/event-logs HTTP/1.1" in tool
        for word, count in (("create_connection(", 1), ("wrap_socket(", 1), ("sendall(", 1)):
            assert tool.count(word) == count, f"containers/caldera-import/caldera_import.py names {word} {tool.count(word)} times"
        for word in ("asyncio", "Thread", "ThreadPool", "ProcessPool", "concurrent", "multiprocessing", "subprocess",
                     "selectors", "os.fork", "for attempt", "urlopen", "HTTPConnection", ".send("):
            assert word not in tool, f"containers/caldera-import/caldera_import.py names {word}; say in docs/SAFETY.md what it sends"
        return f"1 request, cut at {deadline.group(1)} seconds"
    if data["build"] == "signin":
        # signin.py sends each request once the reply to the last is read, in one thread: a sign-in for each account, then
        # the check and its control, or some rounds of reads or handshakes with a pause between them.
        tool = (ROOT / "containers/signin" / "signin.py").read_text()
        for word in ("thread", "Thread", "asyncio", "gather(", "subprocess", "multiprocessing", "concurrent", "selectors", "os.fork"):
            assert word not in tool, f"containers/signin/signin.py names {word}; say in docs/SAFETY.md what it sends at once"
        rounds, gap = (int(re.search(rf"\n{name} = ([0-9]+)", tool).group(1)) for name in ("ROUNDS", "GAP_SECONDS"))
        who = {name: len(re.search(rf"\n{name} = \(([^)]*)\)", tool).group(1).split(",")) for name in ("SWAP_WHO", "UPGRADE_WHO")}
        assert tool.count("for count in range(ROUNDS):") == 3 and tool.count("for _round in range(ROUNDS):") == 1
        # A swap and a seed each ask the check page once for each of SWAP_WHO before the first round and once after the last. A
        # list asks it so before its first object and after each.
        assert len(re.findall(r"(?<!def )check_sessions\(", tool)) == 6, "signin.py checks its sessions at other places; count them here"
        checks = 2 * who["SWAP_WHO"]
        most = {"account": 1 + 2, "swap": 2 + checks + rounds * who["SWAP_WHO"], "seed": 2 + checks + 1 + rounds * who["SWAP_WHO"],
                "upgrade": 1 + rounds * who["UPGRADE_WHO"]}.get(data["catalog_profile"])
        if data["catalog_profile"] == "swaplist":  # two sign-ins and a check, then for each object its rounds and a check after them
            objects, each = int(re.search(r"\nOBJECTS_MOST = ([0-9]+)", tool).group(1)), (rounds + 1) * who["SWAP_WHO"]
            before = 2 + who["SWAP_WHO"]
            # signin.py takes no rate, so the row says so: a list is long enough to pass the scope's pace.
            assert "--rate" not in tool and "--rate" not in argv, "containers/signin/signin.py takes a rate; say it in docs/SAFETY.md"
            return (f"1 request at a time, no rate per second, at most {before + objects * each}: {before} to sign in and check, then {each} for each object, "
                    f"its {rounds} rounds {gap} second apart")
        return f"1 request at a time, at most {most}" + ("" if data["catalog_profile"] == "account" else f", its {rounds} rounds {gap} second apart")
    if data["build"] == "confirm":
        # confirm.py makes one connection and writes one request on it, from the one place that sends.
        tool = (ROOT / "containers/confirm" / "confirm.py").read_text()
        for word in ("thread", "Thread", "asyncio", "gather(", "subprocess", "multiprocessing", "concurrent", "selectors", "os.fork"):
            assert word not in tool, f"containers/confirm/confirm.py names {word}; say in docs/SAFETY.md what it sends at once"
        assert "--rate" not in tool and "--rate" not in argv, "containers/confirm/confirm.py takes a rate; say it in docs/SAFETY.md"
        assert (tool.count("sock.connect("), tool.count("sock.sendall(")) == (1, 1), "confirm.py sends from other places; count them here"
        assert data["estimate"]["requests_at_least"] == {"bearer": 1}
        return "1 request"
    if data["build"] == "oidcflow":
        # oidcflow.py sends each request once the reply to the last is read, in one thread: the discovery document, at most MAX_AUTHORIZE
        # authorize requests and one exchange.
        tool = (ROOT / "containers/oidcflow" / "oidcflow.py").read_text()
        for word in ("thread", "Thread", "asyncio", "gather(", "subprocess", "multiprocessing", "concurrent", "selectors", "os.fork"):
            assert word not in tool, f"containers/oidcflow/oidcflow.py names {word}; say in docs/SAFETY.md what it sends at once"
        assert "--rate" not in tool and "--rate" not in argv, "containers/oidcflow/oidcflow.py takes a rate; say it in docs/SAFETY.md"
        authorize = int(re.search(r"\nMAX_AUTHORIZE = ([0-9]+)", tool).group(1))
        # The base case, one for each variant and the one with no challenge.
        assert authorize == 1 + len(re.search(r"\nVARIANTS = \(([^)]*)\)", tool).group(1).split(",")) + 1
        assert (tool.count('send("GET", '), tool.count('send("POST", ')) == (2, 1), "oidcflow.py sends from other places; count them here"
        return f"1 request at a time, no rate per second, at most {1 + authorize + 1}"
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


def test_web_md_claims_no_egress_proxy():
    """The shared egress forward proxy that M3b decision D12 (GA-057) named stays unbuilt (architecture.md "Proxies",
    the "Egress proxy, designed" row): web.md says Knight has no shared forward proxy, each call runs behind its own
    egress guard, a firewall open to the one address and port the gate approved, and each tool keeps its own rate.
    Later came Knight's per-call egress proxy (architecture.md "Proxies", the
    "Egress proxy, built" row), which the replay profile opts into, so web.md states that proxy's limits and says a
    proxied call also keeps the proxy's sealed log. This test
    also holds that web.md describes the active profile as built, shows the knight-net line in the dry run it gives for
    it, and says what lint reports for a report rendered before the criteria table gained the active row."""
    from knight import cli

    text = (ROOT / "docs" / "tools" / "web.md").read_text()
    flat = " ".join(text.split())
    # The per-call egress proxy owner decision O3 road C built: web.md states its limits in "What it
    # sends": loopback only, the call's own authority alone, and every framed request held to the one built.
    sends = flat.split("**What it sends.**", 1)[1].split("**What it records.**", 1)[0]
    for phrase in ("opts in to Knight's egress proxy", "dials only the proxy on loopback",
                   "the call's trust file, which holds the call's own authority and nothing else",
                   "every request the proxy framed is the one built for the call",
                   "`replay.active` names no `proxy` map", "refuses an https origin before the call"):
        assert phrase in sends, phrase
    safety = flat.split("## Safety notes", 1)[1].split("## Sources", 1)[0]
    for phrase in ("no shared forward proxy", "its own egress guard", "the one address and port the gate approved",
                   "ZAP rate limit rule", "drops every other", "the proxy's sealed log of every decrypted request"):
        assert phrase in safety, phrase
    assert "change log" not in safety
    # The proposed web tools (schemathesis through ffuf) are planned, so their sections name `planned_profiles` and are
    # covered by their own test; this guard holds for the built lane and the egress proxy, so it reads web.md without
    # that block.
    built = flat.split("### schemathesis", 1)[0] + flat.split("## Paid alternatives", 1)[1]
    assert "(design)" not in built and "design sketch" not in built and "planned_profiles" not in built
    active = flat.split("**What runs on knight-net: the `active` profile.**", 1)[1].split("### Playwright", 1)[0]
    for phrase in ("[containers/zap-active/](../../containers/zap-active/README.md)", "`ascanrules`", "keep-out list", "`sandbox/seccomp/zap-active.json`", "`lab-1`", "40018",
                   "runs only on knight-net", "its own signed approval", "`scan_minutes`"):
        assert phrase in active, phrase
    assert cli.DRY_NET_UNCHECKED.strip() in active
    replay = flat.split("### Free verification: replay", 1)[1].split("### schemathesis", 1)[0]
    for phrase in ("`knight verify --emit-calls <folder>`", "`knight verify --approvals <folder>`", "| 40018 SQL Injection |",
                   "the report was rendered with another criteria table of the verifier than this tree holds"):
        assert phrase in replay, phrase
    assert "refused until M3b" not in replay


def test_web_md_and_the_active_readme_say_oast_is_a_dependency_inert_until_an_oast_call():
    """docs/tools/web.md and containers/zap-active/README.md say the active image keeps
    the pinned oast add-on as a dependency of ascanrules, what holds it inert on a normal run, and that an out-of-band
    application security testing (OAST) call with `--oast-listener` points it at Knight's lab listener while the
    build check refuses any public OAST server; neither still lists oast on the keep-out list."""
    web = " ".join((ROOT / "docs" / "tools" / "web.md").read_text().split())
    active = web.split("**What runs on knight-net: the `active` profile.**", 1)[1].split("### Playwright", 1)[0]
    readme = " ".join((ROOT / "containers/zap-active" / "README.md").read_text().split())
    for name, text in (("web.md", active), ("README.md", readme)):
        for phrase in ("`oast`", "`oast-beta-0.26.0.zap`", "dependency", "loopback", "no service", "counters", "(OAST)",
                       "`--oast-listener`", "public OAST server", "a BOAST or interactsh instance",
                       "points oast at Knight's callback listener on the lab network"):
            assert phrase in text, (name, phrase)
        assert "the out-of-band callback add-on (`oast`)" not in text, name
        # The listener check reads the two TCP tables alone, so the docs claim no more than TCP.
        assert "any TCP socket in the container listens on an address that is not loopback" in text, name
        assert "(`/proc/net/tcp` and `tcp6`)" in text, name
        assert "anything in the container listens" not in text, name
        # The wrapper reads back that ZAP keeps its statistics in memory, which the after-scan counter read rests on.
        assert "keeps its statistics in memory" in text and "means no counter moved" in text, name
        # After the scan, before the report, the TCP tables are read again.
        assert "after the scan, before the report, it reads the TCP socket tables again" in text, name


def test_the_decision_records_and_web_md_describe_the_callback_route_as_built():
    """Decision 0023 gains a dated note on the route and its two follow-ups, decision 0019
    a dated note on the callback reproduce block (a note, never a rewrite), and docs/tools/web.md a paragraph on how
    knight verify confirms a blind finding; and the code holds what the pages name."""
    adr = " ".join((ROOT / "docs" / "decisions" / "0023-network-modes.md").read_text().split())
    note = adr.split("- Note, 2026-11-29: M3b pull request 4 builds the callback confirmation as follows", 1)[1]
    for phrase in ("ZAP raises no alert of its own for the callback rule", "exactly one token at the finding's place", "by a full match on its one shape",
                   "never from a reply or from an alert's free text", "the container's id and the time the daemon says it last started",
                   "the log's last index", "a `callback_read` chain entry", "never an address", "its index is above the recorded last index",
                   "a late callback still counts", "there is no rule on the sender", "reads inconclusive", "judged again",
                   "a token Knight makes itself and records before the tool runs", "the peer address and the arrival time",
                   "the separate callback network"):
        assert phrase in note, phrase
    finding = " ".join((ROOT / "docs" / "decisions" / "0019-finding-record.md").read_text().split())
    dated = finding.split("- 2026-11-29: a web finding of a blind rule is verified by a callback, not a replay", 1)[1]
    for phrase in ("changes nothing for a replayed finding", "`callback`", "`run_id`, `chain_seq` and `evidence_sha256`", "`callback_read`",
                   "`source_entry`", "`read_entry`", "`interaction_index` and `interaction_sha256`", "It names no address",
                   "the replay fields or for the callback block", "`findings.problems`", "The three verdict kinds are unchanged",
                   "judges it again as it reads", "stops the listing", "An inconclusive one moves nothing"):
        assert phrase in dated, phrase
    # A note, not a rewrite: the note of 2026-11-03 it adds to is still there, word for word where it starts.
    assert "- 2026-11-03: the schema takes two ids, `knight.finding/1` and `knight.finding/2`" in finding
    web_md = " ".join((ROOT / "docs" / "tools" / "web.md").read_text().split())
    para = web_md.split("**Confirmed by a callback.**", 1)[1].split("**", 1)[0]
    for phrase in ("`callback` section", "ZAP rule 40046", "(OAST)", "ZAP raises no alert of its own for the rule",
                   "\"Blind server-side request forgery probe\"", "the listener's address in no record", "makes no call for such a candidate",
                   "sends the target nothing", "a `callback_read` chain entry", "its container's id and its start time alone, never an address",
                   "the last scan that reported it", "by a full match on the token's one shape", "an interaction above that snapshot carries any of those tokens",
                   "a request carrying this call's token reached Knight's listener after the call began", "It names no sender",
                   "`not_reproduced` when the listener was observed", "holds no token at that place", "judges it again at every read",
                   "one does carry a token the same scan sent at another place", "With no callback of the scan at all it is `inconclusive`",
                   "stops the listing", "\"no replay call\""):
        assert phrase in para, phrase
    from knight import findings, parse, verifier

    assert findings.CALLBACK_READ == "callback_read" and findings.CALLBACK_FIELDS == ("source_entry", "read_entry", "interaction_index", "interaction_sha256")
    assert findings.CALLBACK_READ_FIELDS == ("run_id", "container", "started_at", "interactions", "evidence_sha256")
    assert parse.ZAP_PROBE_RULES[40046]["alert"] == "Blind server-side request forgery probe"
    assert verifier.CALLBACK_DRY.startswith("no replay call")


def test_report_md_says_how_a_probe_and_its_callback_appear_in_each_tier():
    """docs/report.md says a finding a callback confirmed prints callback
    lines in section 4, in whose words, what the sanitized tier does with it, and that a probe no callback confirmed is
    listed nowhere and counted in section 6 under the one line whose words are true of it; and the
    renderer holds the words the page quotes."""
    from knight import report

    page = " ".join((ROOT / "docs" / "report.md").read_text().split())
    four = page.split("- **Section 4, findings.**", 1)[1].split("- **Section 5", 1)[0]
    for phrase in ("A finding a callback confirmed", "callback lines in place of the replay lines", "Knight's own fixed words for a probe of that rule",
                   "since ZAP reported no alert for it", "\"Confirmed by a callback\"", "names the sealed log, so lint rehashes the log",
                   "a callback shows that a request carrying the token the scan sent reached Knight's callback listener after the scan began",
                   "the listener records no sender and no time, so it does not show which host sent the request",
                   "host, path and parameter name as handles, by the rules for any web finding"):
        assert phrase in four, phrase
    six = page.split("- **Section 6, attempts that did not produce a finding.**", 1)[1].split("- **Section 7", 1)[0]
    for phrase in ("A blind probe no callback confirmed is not a finding and is listed in no section of either tier",
                   "in both tiers and only when there is one", "each under the one line whose words are true of it",
                   "Only the first three lines say that a read of the log found no callback of the probe's", "whether its callback arrived is not known",
                   "does not print \"Every finding was verified\"", "A probe in any other state stops the render",
                   "The summary's counts of verified and candidate findings leave them out",
                   "A probe a callback confirmed and the tester then rejected is listed here as any rejected finding is"):
        assert phrase in six, phrase
    # The page quotes each count's words as the renderer prints them, and the old single line is gone from both.
    for words, _said in report.PROBE_LINES.values():
        assert f"\"{words}: N\"" in six, words
    assert "The renderers to `knight.report/11` count the second kind with the first and the third with the last" in six
    assert 'under the second, the third or the last line the section does not print "Every finding was verified"' in six
    assert "Blind probes no callback confirmed: N" not in page and "whose callback Knight's listener did not record" not in page
    # The hash of an interaction is the listener's own figure, and the page and the line both say so.
    for phrase in ("the interaction's SHA-256 is the listener's own figure, for bytes Knight does not keep", "never copies those bytes out",
                   "nothing can check that hash afterwards"):
        assert phrase in four, phrase
    assert report.CALLBACK_LIMIT.startswith("A callback shows that a request carrying the token this scan sent reached Knight's callback listener after the scan began.")
    assert "records no sender and no time, so it does not show which host sent the request." in report.CALLBACK_LIMIT
    source = (ROOT / "src" / "knight" / "report.py").read_text()
    assert 'f"{counted}: {len(held)}. {said}"' in source and '"Confirmed by a callback: run "' in source
    assert "its own figure, for bytes Knight does not keep" in source and "PROBES_NOT_LISTED" not in source


def test_web_md_describes_the_callback_path_and_the_metadata_stop():
    """docs/tools/web.md says what the callback path is held to (the listener as a second
    guard address, never a target, no public ingress in this version, no route off the lab yet) and
    describes the metadata stop as built: reachability only, a harness-only field, never-auto credential_use, and cover
    in waiting while nothing sets the field. The code holds what the paragraph names."""
    web_md = " ".join((ROOT / "docs" / "tools" / "web.md").read_text().split())
    para = web_md.split("**The callback path's limits, and the metadata stop.**", 1)[1].split("**", 1)[0]
    for phrase in ("plants the address of Knight's callback listener and never dials it", "the callback comes from the target",
                   "opens the one approved target and nothing else, for an OAST call too",
                   "a connection from the scan's own container to the listener is dropped.",
                   "would confirm a finding the target never made", "no call is handed one",
                   "by its recorded address, never by a name an operator could set", "never a scan target and carries no finding",
                   "no public OAST ingress in this version:", "no interactsh or BOAST server", "no delegated name off the lab",
                   "refuse any callback address that is not the lab listener", "a blind class is tested in the lab alone",
                   "the gate proves the address is Knight's recorded listener",
                   "An OAST scan off the lab is refused, and a call on `knight-net` leaves the lab only through the net relay, so no callback crosses it",
                   "reached a cloud metadata address stops at reachability",
                   "fetches nothing from it", "the harness-only field `metadata_reach`", "the never-auto effect `credential_use`",
                   "its own signed approval at every autonomy level", "`autonomy.allow_never_auto`",
                   "lifts that only for a call that is not exploit class web work",
                   "only where a standing approval or the autonomous level would otherwise run the call",
                   "signed-only whenever it carries `credential_use`", "a listener address that is not loopback, the listener's name or a private address",
                   "A `metadata_reach` that is not a cloud metadata address is refused outright",
                   "No profile and no planner rule sets the field yet", "cover in waiting, not live cover"):
        assert phrase in para, phrase
    from knight import run

    assert "metadata_reach" in run.HARNESS_ONLY and "callback_address" in run.HARNESS_ONLY
    rego = (ROOT / "policy" / "gate.rego").read_text()
    # The rule that gives a metadata reach its effect, as the gate writes it.
    assert 'call_effects contains "credential_use" if {\n\tmetadata_reach_present\n\tmetadata_reach_address\n}' in rego
    # Nothing sets the field yet: no profile and no planner rule names it.
    for folder in ("profiles", "src/knight/rules"):
        assert (ROOT / folder).is_dir(), folder
        for path in sorted((ROOT / folder).rglob("*")):
            if path.is_file() and path.suffix in (".yaml", ".py"):
                assert "metadata_reach" not in path.read_text(), path


def test_threat_model_says_the_scans_guard_opens_no_second_address_and_no_public_ingress():
    """docs/threat-model.md's boundary row for the callback
    listener says the scan plants its address and never dials it, so the scan's guard opens the one approved target
    alone, that the listener is never a scan target, with no public ingress in this version, and the gate's table holds
    a row for the metadata stop whose named tests exist."""
    threat = (ROOT / "docs" / "threat-model.md").read_text().splitlines()
    listener = next(line for line in threat if line.startswith("| B10 | Lab application to Knight's callback listener |"))
    for phrase in ("scan plants its address and never dials it", "the scan's guard opens the one approved target alone",
                   "drops a connection from the scan's own container to the listener",
                   "is never a scan target", "confirms only an interaction whose token matches the call's own",
                   "an image built locally on a base pinned by digest", "the gate proves the address is Knight's recorded listener",
                   "There is no public OAST ingress in this version:", "refuse any callback address that is not this listener",
                   "an OAST scan off the lab is refused, so a call on `knight-net`, which leaves the lab only through the net relay, carries no callback off it"):
        assert phrase in listener, phrase
    stop = next(line for line in threat if line.startswith("| Elevation of privilege | A finding proves server-side request forgery to a cloud metadata address"))
    for phrase in ("stops at reachability", "the harness-only field `metadata_reach`", "which admission drops from an outside caller",
                   "the never-auto effect `credential_use`", "`autonomy.allow_never_auto`", "is refused outright",
                   "only for a call that is not exploit class web work", "where a standing approval or the autonomous level would otherwise run the call",
                   "is signed-only whatever the scope lists",
                   "Built and tested as cover in waiting", "the reached address is not bound by the approval until a follow-up is built"):
        assert phrase in stop, phrase
    rego_tests = (ROOT / "policy" / "gate_metadata_test.rego").read_text()
    for name in ("test_a_finding_reaching_a_metadata_address_stops_at_reachability",
                 "test_a_credential_fetch_follow_up_carries_credential_use_so_autonomy_runs_it_only_when_the_scope_names_it",
                 "test_a_metadata_reach_that_is_not_a_metadata_address_is_denied"):
        assert f"`{name}`" in stop and f"\n{name} if {{" in rego_tests, name
    unit_tests = (ROOT / "tests" / "test_gate_metadata.py").read_text()
    for name in ("test_a_metadata_reach_follow_up_runs_signed_and_autonomy_runs_it_only_when_the_scope_names_credential_use",
                 "test_no_shipped_planner_rule_proposes_a_metadata_reach_follow_up"):
        assert f"`{name}`" in stop and f"\ndef {name}(" in unit_tests, name
    # The roadmap's M3b row says the callback half is built in the lab alone, that its live test has passed in the CI
    # lab-3 job (2026-12-03) and that it runs in lab-9 now.
    row = next(line for line in (ROOT / "docs" / "roadmap.md").read_text().splitlines() if line.startswith("| M3b |"))
    assert "The callback half of the second sentence is built in the lab alone" in row
    assert "Its live test, `tests/live/test_oast_live.py`, has passed in the CI `lab-3` job (2026-12-03) and runs in `lab-9` now" in row
    assert "has not yet passed in the CI" not in row
    lab_9 = (ROOT / ".github" / "workflows" / "ci.yml").read_text().split("\n  lab-9:\n", 1)[1].split("\n  repo-checks:\n", 1)[0]
    assert "tests/live/test_oast_live.py" in lab_9
    assert "there is no public OAST ingress in this version" in row


def test_decision_0023_notes_that_the_scans_guard_opens_no_second_address():
    """Decision 0023 holds a dated note that the second address stays shut, a note and never a rewrite
    of the note of 2026-11-28 it corrects, and the run loop is built as the note says: the gate is handed the callback
    fields, and the guard is handed no callback."""
    adr = (ROOT / "docs" / "decisions" / "0023-network-modes.md").read_text()
    note = next(line for line in adr.splitlines() if line.startswith("- Note, 2026-11-29, the second address stays shut:"))
    for phrase in ("The real scan never dials the listener", "the callback comes from the target, which is outside the scan's guard",
                   "counted no connection on the guard's callback leg", "confirmed a finding the target never made",
                   "the run loop hands the scan's guard no callback", "opens the one approved target and nothing else for an OAST call as for any other",
                   "a connection from the scan's own container to the listener is dropped",
                   "The gate is still handed the callback fields and still proves the planted address is Knight's recorded listener",
                   "now holds for every call with no exception", "stays as it is, with its tests, and no call uses it", "by a decision of its own"):
        assert phrase in note, phrase
    # The note of 2026-11-28 it corrects is still there, word for word where it starts.
    assert "- Note, 2026-11-28: M3b pull request 4 adds an out-of-band application security testing (OAST) ingress" in adr
    source = (ROOT / "src" / "knight" / "run.py").read_text()
    assert 'call["callback_address"] = oast_endpoint.address' in source and 'call["callback_port"] = oast_endpoint.port' in source
    # No call of the run loop hands a guard a callback: neither keyword is written anywhere in it.
    assert source.count("container.Isolation(") == 2 and "callback=" not in source and "oast=" not in source
    from knight import container

    assert (container.Isolation.__dataclass_fields__["callback"].default, container.Isolation.__dataclass_fields__["oast"].default) == (None, False)


def test_decision_0023_notes_how_a_knight_net_call_leaves_the_lab_and_how_it_was_built():
    """Decision 0023's last note says how a knight-net
    call is to leave the lab, with three corrections: what stays refused off the lab is refused per call and
    the run goes on, a second off-lab call waits in the commit's slot, and the out-of-band case is the call, not the
    profile. It says nothing is built yet and the note of 2026-11-07 holds until the pull request merges. Commit 5 builds
    what it says in the run loop: the refusal that stopped the run is gone, and the per-call refusals it names are
    there (tests/test_run.py holds their behaviour)."""
    adr = (ROOT / "docs" / "decisions" / "0023-network-modes.md").read_text()
    notes = [line for line in adr.split("\n## Notes\n", 1)[1].splitlines() if line.startswith("- Note, ")]
    start = "- Note, 2026-12-20: M3b pull request 13 decides how a call on `knight-net` leaves the lab"
    dated = [n for n in notes if n.startswith(start)]
    assert len(dated) == 1 and adr.count(start) == 1, "decision 0023 has no one note of 2026-12-20 for M3b pull request 13"
    note = dated[0]
    for phrase in ("how a call on `knight-net` leaves the lab", "Nothing of it is built yet",
                   "the note of 2026-11-07 holds as written", "`run.NET_OFF_LAB`",
                   "the net relay on the Mac and the turn in the guest", "[decision 0020](0020-knight-re-confined-vm.md), point 6",
                   "one IPv4 address", "the sandbox cannot name an address.",
                   "the refusal that stops the run is lifted for that call",
                   "refused per call, as class `policy`, and the run's other calls go on", "an IPv6 target",
                   "`run.is_oast_call`", "its `oast` input set", "there is no public OAST ingress", "its callback inert",
                   "names no `egress_port`", "one address and one port",
                   "one at a time", "one more slot", "as a busy address does", "`infra_transient`",
                   "no run credential counts", "until `knight reconcile` abandons its start or `knight halt` frees it",
                   "the relay's pid and start time", "never signalled", "Items 1 to 3 are unchanged"):
        assert phrase in note, f"the note of 2026-12-20 does not say {phrase!r}"
    # The note of 2026-11-07 it builds on is still there, word for word where it starts.
    assert "- Note, 2026-11-07: M3b pull request 1a adds knight-net" in adr
    assert "knight-net has no route off the lab before M3b pull request 13." in adr
    # It is built since, and a note of 2026-12-21 says how, a note and never a rewrite of the one above it;
    # the note of 2026-12-22, the last, follows it.
    # The note of 2026-12-24 shipped the road shut, and the first note of 2026-12-31 opens it. The second says which of the
    # two calls that waited beside the road takes it, and what the live token check then sends; the third, the last, lets the other go.
    assert notes[-1].startswith("- Note, 2026-12-31, the sign-in walk speaks https:")
    for phrase in ("before it sends anything", "goes off the lab over https", "Over http it is still refused there"):
        assert phrase in notes[-1], f"the last note of 2026-12-31 does not say {phrase!r}"
    assert notes[-2].startswith("- Note, 2026-12-31, the two that waited beside the road:")
    for phrase in ("the live token check goes off the lab", "in clear over `http`", "at level `ask` each call is signed", "`allow_never_auto`", "The sign-in walk stays in the lab"):
        assert phrase in notes[-2], f"the second note of 2026-12-31 does not say {phrase!r}"
    assert notes[-3].startswith("- Note, 2026-12-31: the maintainer opens the road off the lab.")
    for phrase in ("are gone", "an exploit class call under its signed approval", "has not been shown on a Mac", "no limit on what", "stays in the lab"):
        assert phrase in notes[-3], f"the first note of 2026-12-31 does not say {phrase!r}"
    assert notes[-4].startswith("- Note, 2026-12-24:") and notes[-5].startswith("- Note, 2026-12-22:")
    for phrase in ("`replay.send` and `replay.race`", "`zap.active`, `zap.api` and `playwright.browse`", "`run.NET_OFF_LAB_WAITS`", "as `policy`", "until the road was shown on a Mac", "`run.NET_OFF_LAB_SHOWN` is false", "`run.NET_OFF_LAB_UNSHOWN`", "the road as built"):
        assert phrase in notes[-4], f"the note of 2026-12-24 does not say {phrase!r}"
    built = notes[-6]
    assert built.startswith("- Note, 2026-12-21: M3b pull request 13 commit 5 builds the note of 2026-12-20 in the run loop, and this note holds where they differ.")
    for phrase in ("`run.NET_OFF_LAB` and the refusal that stopped the run are gone", "one IPv4 address and port",
                   "Still refused for the one call, as `policy`", "`run.NET_OFF_LAB_STAND_IN`", "an IPv6 target", "an OAST scan",
                   "a profile with no `egress_port`", "before the stamp, the chain and the rows",
                   "just before the tool and before the claim", "whether an open start names a relay", "`infra_transient`",
                   "asks it again under the chain's lock", "A relay that refuses the address is `policy`",
                   "a relay port another process holds is `infra_transient`", "is `infra_fatal`",
                   "The start names the relay's pid and start time", "marks the call `unstopped`", "`audit.close_relays`",
                   "before it reaches any daemon", "`confine.relay_listener_problems`", "`127.0.0.1` alone",
                   "marks the daemon spent", "Items 1 to 3 are unchanged"):
        assert phrase in built, f"the note of 2026-12-21 does not say {phrase!r}"
    from knight import run

    assert not hasattr(run, "NET_OFF_LAB")
    source = (ROOT / "src" / "knight" / "run.py").read_text()
    assert "refuse([NET_OFF_LAB]" not in source and "return refuse([refused_off_lab], failure.POLICY)\n" in source
    for name in ("NET_OFF_LAB_IPV6", "NET_OFF_LAB_OAST", "NET_OFF_LAB_NO_PORT"):
        assert isinstance(getattr(run, name), str), name
    assert callable(run.is_oast_call)


def test_the_pages_say_what_the_security_fix_round_changed_in_the_callback_path():
    """Decision 0023 holds one more dated note, a note
    and never a rewrite of the notes it corrects, and web.md, the threat model, the two listener readmes, the wrapper's
    readme and the binding's docstring say what is built: any of the scan's own tokens at a place confirms, one token
    at two places is refused, the wrapper's baseline is the token in a raw request line, a scope target that covers the
    listener refuses an out-of-band call in words of its own, as a target off the listener's network does in the
    listener proof's, and the hash of an interaction is the listener's own figure. They also say what stays as it was:
    a call that is not an out-of-band call is not checked against the listener's address. The code holds
    what the pages name."""
    adr = (ROOT / "docs" / "decisions" / "0023-network-modes.md").read_text()
    note = next(line for line in adr.splitlines() if line.startswith("- Note, 2026-11-29: four things in the notes above are built otherwise"))
    for phrase in ("built otherwise, and this note holds", "The first note of 2026-11-29 says exactly one token at the finding's place",
                   "takes every token the scan's own vouched record holds at that place", "carries any of them confirms the finding and is the one the verdict cites",
                   "Every such token is that scan's own, so nothing foreign is accepted", "A place with no token reads inconclusive",
                   "refuses a scan report in which one token sits in records of two places",
                   "A token found in the request line of any request in ZAP's history that is not the active scan's own is one the scan did not make",
                   "on any path or under any name, whether it stands as written or with its percent escapes undone once", "has no request line to read fails the call closed",
                   "refused when any scope target covers the listener (its address, a range that holds it, or a name the scope's resolved record points at it)",
                   "in fixed words of its own", "when its own target is not on the listener's network",
                   "The run loop reads the listener for an OAST call alone", "a call that is not one is not checked against the listener's address",
                   "A name the scope lists with no resolved record the gate cannot place", "the verifier closes that case within one engagement: it", "A second engagement scanning the same listener the verifier does not see, so that case stays open",
                   "Reading the listener before every call was weighed and not built:", "to a temporary name it then renames",
                   "the listener's own figure for bytes Knight does not keep", "No copy-out is built"):
        assert phrase in note, phrase
    # The notes it corrects are still there, word for word where they start.
    for start in ("- Note, 2026-11-29: M3b pull request 4 builds the callback confirmation as follows", "- Note, 2026-11-29, the second address stays shut:"):
        assert start in adr, start
    web_md = " ".join((ROOT / "docs" / "tools" / "web.md").read_text().split())
    confirmed = web_md.split("**Confirmed by a callback.**", 1)[1].split("**", 1)[0]
    for phrase in ("A token found in the request line of any request that is not the scan's own is one the scan did not make",
                   "on any path and under any name, whether it stands as written or with its percent escapes undone once", "has no request line to read fails the call closed",
                   "refuses a scan report in which one token sits in records of two places", "gives every token it sent at the finding's place",
                   "Every such token is that scan's own, so none is foreign", "the verdict cites the first such interaction in the log's own order",
                   "no interaction above the snapshot carries any of them"):
        assert phrase in confirmed, phrase
    assert "exactly one token" not in confirmed and "the one token it sent" not in confirmed
    limits = web_md.split("**The callback path's limits, and the metadata stop.**", 1)[1].split("**", 1)[0]
    for phrase in ("The gate holds that for an OAST call, the one call the harness reads the listener for",
                   "refused too when any scope target covers the listener", "as a range that holds it (the lab network listed whole among them)",
                   "in fixed words of its own: \"the scope covers Knight's own callback listener, so callback calls are refused\"",
                   "A call that is not an OAST call is not checked against the listener's address",
                   "a scope that covers the listener can send such a call to it",
                   "a name the scope lists with no resolved record the gate cannot place", "A second engagement scanning the same listener is not protected",
                   "when its own target is not on the listener's network"):
        assert phrase in limits, phrase
    assert "every call, not for an OAST call alone" not in web_md
    row = next(line for line in (ROOT / "docs" / "threat-model.md").read_text().splitlines() if line.startswith("| B10 |"))
    assert "an OAST call is refused when its target is the listener, when the scope's addresses, ranges or resolved record cover the listener, or when its own target is off the listener's network" in row
    assert "a name the scope lists with no resolved record the gate does not see, which knight verify closes within one engagement" in row and "a second engagement scanning the same listener stays open" in row
    # The two places that still said a call opens the listener say what is built, plants and never dials.
    readme = " ".join((ROOT / "containers/oast" / "README.md").read_text().split())
    for phrase in ("plants this listener's address in the requests it sends and never dials it", "the callback comes from the lab application",
                   "opens its one approved target and nothing else", "a connection from the scan's own container to this listener is dropped",
                   "to a temporary name that is then renamed, so the hash name holds a whole request or nothing",
                   "never copies the raw bytes out", "the listener's own figure for bytes Knight does not keep"):
        assert phrase in readme, phrase
    assert "second guard address" not in readme and "in addition, this listener" not in readme and "The raw bytes are the evidence" not in readme
    lab_readme = " ".join((ROOT / "lab" / "oast" / "README.md").read_text().split())
    assert "never copies the raw bytes out" in lab_readme and "the listener's own figure for bytes Knight does not keep" in lab_readme
    from knight import binding, parse, run
    from knight.verify import web

    doc = " ".join(binding.network_mode.__doc__.split())
    assert "may plant the address of Knight's callback listener" in doc and "plants the address and never dials it" in doc
    assert "the scan's guard opens no second address" in doc and "also opens Knight's callback listener" not in doc
    active_readme = " ".join((ROOT / "containers/zap-active" / "README.md").read_text().split())
    for phrase in ("A token found in the request line of any request in the history that is not the active scan's own is one the scan did not make",
                   "searched as raw text, and with its percent escapes undone once, and never parsed",
                   "on the path and parameter it was served at or on any other", "has no request line to read fails the call with no report"):
        assert phrase in active_readme, phrase
    # The code the pages name.
    source = (ROOT / "src" / "knight" / "run.py").read_text()
    # The listener is read inside the branch an OAST call alone takes, and its three fields are set there.
    branch = source.split("if is_oast_call(call, values, catalog_raw):", 1)[1].split("verified_scope = prover.attach_address(", 1)[0]
    assert source.count("lab.oast_listener_endpoint(") == 1 and "oast_endpoint = lab.oast_listener_endpoint(oast_daemon)" in branch
    assert 'call["oast_listener"] = oast_endpoint.address' in branch
    assert "knight lab down" in run.OAST_NO_SNAPSHOT and "knight lab up --oast" in run.OAST_NO_SNAPSHOT
    rego = (ROOT / "policy" / "gate.rego").read_text()
    assert "not scope_covers_listener" in rego and "net.cidr_contains(input.oast_network, resolved_address)" in rego
    assert 'deny contains "the scope covers Knight\'s own callback listener, so callback calls are refused" if {' in rego
    assert callable(web.callback_tokens) and not hasattr(web, "callback_token")
    assert parse.ZAP_PROBE_PLACE == ("scheme", "host", "port", "method", "path", "param")
    active = (ROOT / "containers/zap-active" / "active.py").read_text()
    assert "def held_tokens(" in active and "token not in baseline" in active and "has no request line to read" in active
    for copy in (ROOT / "containers/oast" / "listener.py", ROOT / "lab" / "oast" / "listener.py"):
        text = copy.read_text()
        assert "os.replace(partial, path)" in text and 'open(path, "xb")' not in text, copy
        assert "the listener's own figure for bytes Knight does not keep" in " ".join(text.split()), copy


def test_the_active_readme_says_how_an_oast_call_records_what_it_sent():
    """containers/zap-active/README.md says ZAP raises no alert of its own for the callback rule, that the wrapper reads
    what the scan sent from ZAP's own history for an out-of-band application security testing (OAST) call only, the one
    exact form a record is made for, what a record holds and does not, that a planted link makes none, and that a cap
    passed fails the call; and the wrapper holds what the page names."""
    readme = " ".join((ROOT / "containers/zap-active" / "README.md").read_text().split())
    for phrase in ("ZAP raises no alert of its own for the callback rule", "For an OAST call only", "ZAP's own message history",
                   "sending the target nothing more", "(`callback_probes` in `active.py`)", "the whole of `http://<listener>:<port>/<token>`",
                   "the method, the URL without its query, the parameter's name and the token", "`knightCallbackProbes`",
                   "never among ZAP's alerts", "The listener's address is in no record",
                   "a link the target planted makes no record", "capped by count and by size", "fails the call with no report",
                   "only when its listener later records a request carrying that token",
                   "A plain active scan makes none of these reads"):
        assert phrase in readme, phrase
    active = (ROOT / "containers/zap-active" / "active.py").read_text()
    assert "def callback_probes(" in active and 'PROBES_KEY = "knightCallbackProbes"' in active
    for cap in ("HISTORY_MAX_MESSAGES", "HISTORY_MAX_SENT", "HISTORY_MAX_BYTES"):
        assert f"if int(total) > {cap}" in active or f"if len(ids) > {cap}" in active or f"if read > {cap}" in active, cap


# The words the docs give the wrapper's refusal of an IPv6 literal
# origin, held here and by tests/test_limitations.py's row test.
IPV6_LITERAL_DOCS = (
    "refuses, before ZAP starts, a `--host` that is an IPv6 literal, bracketed or bare, a zone id included",
    "ZAP 2.17.0's spider and accessUrl escape a literal's brackets (`http://%5B::1%5D:8000/`), and its network add-on then "
    "cannot reach the host, so Knight refuses the literal",
)
# What is true of a family 6 ZAP call through Knight (src/knight/run.py family_refusal, since
# neither ZAP profile names family_args), of the wrapper's refusal as a second layer, of ZAP reaching an IPv6 target
# by name (shown by a live rate test), of containers/zap/baseline.py, and of row Z6L. The first phrase is narrowed to the calls
# the gate allows, since family_refusal runs only after the gate's answer.
ZAP_FAMILY6_DOCS = (
    "every family 6 ZAP call the gate allows is recorded untested as a policy refusal, before the claim and before any "
    "container starts (`src/knight/run.py` `family_refusal`), because neither ZAP profile names `family_args`",
    "The wrapper's literal refusal is a second layer",
    "ZAP itself reaches an IPv6 target by a name",
    "on the container's loopback with no network (`--network none`)",
    "`containers/zap/baseline.py` refuses no literal: it takes an IPv6 literal into the same spider call, with the same bracket "
    "escaping, and its change rides with Z6L",
    "Z6L: the ZAP lanes serve family 6 (family_args for both ZAP profiles, the IPv6 path and guard for them, the "
    "literal fix, and a live lab test over IPv6)",
)
# web.md and the active README say the condition itself where the row in known-gaps.md names it Z6L.
ZAP_LITERAL_LATER = (
    "`containers/zap/baseline.py` refuses no literal: it takes an IPv6 literal into the same spider call, with the same bracket "
    "escaping, and its change comes when the ZAP lanes serve family 6 (family_args for both ZAP profiles, the IPv6 path "
    "and guard for them, the literal fix, and a live lab test over IPv6)")
# The wrapper reads an IPv4-mapped --host as Knight reads it (src/knight/run.py
# call_family and gate.rego call_family) before its literal refusal, and leaves the translated spellings refused.
# Knight reads the bare spelling, with or without the one trailing dot the gate takes off, as its
# IPv4 address; a bracketed target is malformed to the gate (is_ip and hostname both fail), which refuses it, so the
# wrapper's reading of the bracketed spelling is its own and the docs say so apart.
ZAP_MAPPED_DOCS = (
    "It first reads an IPv4-mapped `--host` (`::ffff:a.b.c.d`), in any case, with or without the one trailing dot the "
    "gate takes off, as its IPv4 address, as Knight reads it (`src/knight/run.py` `call_family` and the gate's "
    "`call_family`)",
    "It reads the bracketed spelling the same way, though the gate refuses a bracketed target",
    "ZAP's context, spider, active scan and rate rule name that IPv4 address",
    "6to4, Network Address Translation from IPv6 to IPv4 (NAT64) and Teredo spellings are not rewritten",
)
# A family 6 ZAP call is recorded untested only once the gate allows it (src/knight/run.py
# execute asks the gate before family_refusal), and one the gate refuses first is the gate's refusal; The
# rate6.lab.test parameter has passed in a local run and in no continuous integration lab job yet.
ZAP_GATE_FIRST_DOCS = (
    "That holds for baseline and active, by an IPv6 literal or by a name answering with an IPv6 address record (AAAA)",
    "A call the gate refuses first, by address family or by scope, comes back as a gate refusal",
)
ZAP_RATE6_LOCAL_DOCS = (
    "in a local run, the live rate test's `rate6.lab.test` parameter",
    "The continuous integration lab job runs that parameter on every pull request, and it stays held as a local "
    "result until that job is first seen to pass",
)
# Older wording that was removed: the refusal placed after the container's start, and the reader sent to a name.
# The pages no longer hold the claim that the refusal serves only the image run directly: its one exception was the
# IPv4-mapped spelling, which the wrapper now reads as its IPv4 address.
ZAP_FAMILY6_GONE = (
    "reach an IPv6 host by a name",
    "comes after the gate and the container's start",
    "a refusal before any container starts rides with row Z6L",
    "for the image run directly",
    # The claim that every family 6 ZAP call is recorded untested, the gate's refusals included.
    "every family 6 ZAP call, baseline and active,",
    # The claim that Knight reads the bracketed mapped spelling as its IPv4 address.
    "`--host` (`::ffff:a.b.c.d`), bracketed or bare, in any case, as its IPv4 address, as Knight reads it",
)


def parametrized(test) -> list[tuple]:
    """The argument values of a test's one parametrize mark, each as a tuple."""
    [mark] = [m for m in test.pytestmark if m.name == "parametrize"]
    return [tuple(values) for values in mark.args[1]]


def lab_live_modules(ci: dict) -> set[str]:
    """The test modules the live step of every lab job runs: a job named lab or lab-<n>, a step that sets
    KNIGHT_LAB_TESTS to "1", as scripts/check_repo.py reads the lab steps (LAB_JOB, _is_live_step)."""
    modules: set[str] = set()
    for name, job in (ci.get("jobs") or {}).items():
        if not re.fullmatch(r"lab(-[0-9]+)?", str(name)):
            continue
        for step in job.get("steps") or []:
            if isinstance(step, dict) and (step.get("env") or {}).get("KNIGHT_LAB_TESTS") == "1":
                modules.update(word for word in str(step.get("run", "")).split() if word.startswith("tests/"))
    return modules


def test_web_md_and_the_active_readme_say_knight_records_every_family_6_zap_call_untested_before_any_container():
    """docs/tools/web.md and containers/zap-active/README.md say that through Knight every family 6 ZAP call is
    recorded untested before the claim and before any container (family_refusal), that active.py's refusal of an IPv6
    literal is a second layer, with its cause, that ZAP itself reaches an IPv6 target by a name, that containers/zap/baseline.py
    takes a literal into the same spider call, and what row Z6L is. Neither still places the refusal after the
    container's start or sends the reader to a name. Failed before the docs said so. Each says the
    wrapper first reads an IPv4-mapped --host as its IPv4 address, as Knight reads it, and no longer says the refusal
    serves only the image run directly. Failed before the docs said so. Each says a family 6 ZAP call is
    recorded untested only once the gate allows it, that one the gate refuses first is a gate refusal, and that the
    continuous integration lab job runs rate6.lab.test on every pull request and it stays a local result until that job
    is first seen to pass. Failed before the docs said so."""
    web = " ".join((ROOT / "docs" / "tools" / "web.md").read_text().split())
    active = web.split("**What runs on knight-net: the `active` profile.**", 1)[1].split("### Playwright", 1)[0]
    readme = " ".join((ROOT / "containers/zap-active" / "README.md").read_text().split())
    for name, text in (("web.md", active), ("README.md", readme)):
        for phrase in (*IPV6_LITERAL_DOCS, *ZAP_FAMILY6_DOCS[:-2], ZAP_LITERAL_LATER, *ZAP_MAPPED_DOCS, *ZAP_GATE_FIRST_DOCS, *ZAP_RATE6_LOCAL_DOCS):
            assert phrase in text, (name, phrase)
        for phrase in ZAP_FAMILY6_GONE:
            assert phrase not in text, (name, phrase)
        # The mapped reading comes before the refusal it keeps a mapped spelling from.
        assert text.index(ZAP_MAPPED_DOCS[0]) < text.index(IPV6_LITERAL_DOCS[0]), name
        # The gate's answer comes first: the gate refusal sentence follows the untested one, and the local run claim
        # follows the rate6.lab.test result it qualifies.
        assert text.index(ZAP_FAMILY6_DOCS[0]) < text.index(ZAP_GATE_FIRST_DOCS[1]), name
        assert text.index(ZAP_RATE6_LOCAL_DOCS[0]) < text.index(ZAP_RATE6_LOCAL_DOCS[1]), name
    # The cause the docs give is the one the wrapper prints.
    assert IPV6_LITERAL_DOCS[1].replace("`", "") in (ROOT / "containers/zap-active" / "active.py").read_text()
    # The readings the docs name are where they say.
    assert "def call_family(" in (ROOT / "src" / "knight" / "run.py").read_text()
    assert "call_family := " in (ROOT / "policy" / "gate.rego").read_text()
    # The order the docs give is the run's (src/knight/run.py _execute, which execute calls): at each of its two
    # places, the gate is asked, and its refusal returned, before family_refusal.
    import inspect

    from knight import run

    source = inspect.getsource(run._execute)
    refusals = [i for i in range(len(source)) if source.startswith("untested = family_refusal(", i)]
    assert len(refusals) == 2
    for refusal in refusals:
        assert source.rindex("gate.ask(", 0, refusal) < source.rindex("return refuse_gate(verdict)", 0, refusal)
    # The rate6.lab.test parameter the docs name is the live rate test's, and that test is a lab test, which runs in
    # continuous integration only in a lab job. Each check reads its own object, the rate test's
    # parametrize mark and the live step of a lab job, since a search of the whole file also found the unit test's
    # tuple and the unit shard's list line.
    import importlib

    import yaml

    rate_test = importlib.import_module("test_zap").test_the_active_scan_holds_the_sends_a_target_sees_to_the_scopes_rate
    assert ("rate6.lab.test", "::1") in parametrized(rate_test)
    assert any(m.name == "skipif" and "KNIGHT_LAB_TESTS=1" in m.kwargs.get("reason", "") for m in rate_test.pytestmark)
    ci = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())
    assert "tests/test_zap.py" in lab_live_modules(ci)
    # The reason the docs give is the profiles' own: neither ZAP profile serves family 6, so the phrase and the fact
    # can only change together.
    from knight import profile

    for catalog_profile in ("baseline", "active"):
        prof = profile.load("web", "zap", catalog_profile=catalog_profile)
        assert prof.serves(4) and not prof.serves(6), catalog_profile


def test_the_active_dockerfile_header_names_oast_and_what_check_active_fails_on():
    """The comment that opens containers/zap-active/Dockerfile says the image keeps oast as the
    dependency of ascanrules, held inert by active.py, pinned like the rest, and that `check active` fails on an oast
    file other than the pinned one and on a declared dependency the image does not meet."""
    lines = (ROOT / "containers/zap-active" / "Dockerfile").read_text().splitlines()
    header = " ".join(" ".join(line.lstrip("# ") for line in lines[: next(i for i, line in enumerate(lines) if not line.startswith("#"))]).split())
    for phrase in ("ascanrules plus its dependency oast", "ascanrules release 84 and oast 0.26.0", "ACTIVE_DEPENDENCIES",
                   "held inert by active.py", "each pinned by SHA-256", "an oast file other than the pinned one",
                   "declares a dependency the image does not meet"):
        assert phrase in header, phrase
    assert "the ascanrules release it pins" not in header


def test_the_zap_docs_name_the_dependency_check_of_both_modes_and_the_two_active_pins():
    """`harden.py check` fails the build in both modes when a kept add-on declares a dependency the
    image does not meet. web.md's two descriptions of the build check say so, and the re-pin steps in
    docs/tool-freshness.md name both extra add-ons of the active image, ask for the new ascanrules' oast range, and say
    what the check then fails on."""
    web = " ".join((ROOT / "docs" / "tools" / "web.md").read_text().split())
    baseline = web.split("**What runs today: the `baseline` profile.**", 1)[1].split("**What runs on knight-net", 1)[0]
    active = web.split("**What runs on knight-net: the `active` profile.**", 1)[1].split("### Playwright", 1)[0]
    for name, text in (("baseline", baseline), ("active", active)):
        assert "declares a dependency" in text and "outside the declared range" in text, name
    fresh = " ".join((ROOT / "docs" / "tool-freshness.md").read_text().split())
    zap = fresh.split("## ZAP: why a base image bump fails the build on purpose", 1)[1].split("## Adding a build folder", 1)[0]
    assert "`ascanrules` and its dependency `oast`" in zap
    assert "the extra add-on, `ascanrules`," not in zap and "extra add-on, `ascanrules`, in" not in zap
    step2 = zap.split("2. ", 1)[1].split("3. ", 1)[0]
    assert "`oast` range" in step2 and "`ZapAddOn.xml`" in step2
    step4 = zap.split("4. ", 1)[1]
    assert "declares a dependency" in step4 and "outside the declared range" in step4


def test_the_pages_say_that_no_sign_in_of_knights_signs_out():
    """Each profile of the sign-in tool is named with the sessions it leaves open. Failed before its fix: only the signed-in
    browser's row said that nothing signs out."""
    import yaml

    text = (ROOT / "docs" / "engineering" / "known-gaps.md").read_text(encoding="utf-8")
    [row] = [line for line in text.splitlines() if line.startswith("| The sign-in tool leaves the sessions it opened open")]
    profiles = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]["signin"]["profiles"]
    assert all(f"`signin.{name}`" in row for name in profiles), sorted(profiles)
    assert "nothing signs out" in row and "tell the client" in row


def test_safety_md_rates_match_the_profiles():
    """Each default rate in docs/SAFETY.md is the one the profile, the catalog and the tool's own cap give, so the doc
    cannot drift from the files Knight runs."""
    rows = _safety_rows()
    for data, entry in _safety_profiles():
        assert data["id"] in rows, f"docs/SAFETY.md has no row for {data['id']}"
        assert rows[data["id"]][4] == _safety_rate(data, entry), data["id"]


def test_scope_md_names_signed_only_calls_and_shows_a_standing_approval_one_can_cover():
    """zap/active is signed-only (gate.rego `signed_only`), and
    docs/scope.md showed a standing approval for it, said naming all five effects makes a run fully autonomous, and
    said ZAP active submits forms, which containers/zap-active/active.py never lets it do. Failed before its fix."""
    import yaml

    text = (ROOT / "docs" / "scope.md").read_text()
    flat = " ".join(text.split())
    example = text.split("`autonomy` is explained below.", 1)[1].split("### Autonomy and never-auto effects", 1)[0]
    entry = yaml.safe_load(example.split("```yaml", 1)[1].split("```", 1)[0])["standing_approvals"][0]
    assert (entry["lane"], entry["tool"], entry["profile"]) == ("ai", "garak", "harmful-content")
    assert "web/zap/active" not in example and "allow_never_auto" not in example
    autonomy = flat.split("### Autonomy and never-auto effects", 1)[1].split("### Knowledge level", 1)[0]
    for phrase in ("Some calls are signed-only: exploit class web work with the never-auto effect `data_change` or `credential_use`",
                   "Every exploit class profile of nuclei is signed-only too, whatever the scope says of it: today `default-logins`, which signs in, and `file-read` and `kev-verify`, which read a file of the target's server",
                   "every replay of exploit class work", "so is every exploit class call of a plan made from an adversary profile",
                   "No standing approval, autonomy level or `allow_never_auto` entry covers them",
                   "Naming all five makes the run fully autonomous, except for signed-only calls, which still need their own signed approval",
                   "ZAP `active` sends attack values in the query string of GET requests, which a target may act on; it never submits a form"):
        assert phrase in autonomy, phrase
    assert "submits forms" not in flat
    # The spider follows GET forms, so the data_change row says the scan never submits a form with POST.
    assert "query string of GET requests, which a target may act on; it never submits a form with POST |" in text
    active =(ROOT / "containers/zap-active" / "active.py").read_text()
    assert 'zap.action("spider", "setOptionPostForm", Boolean="false")' in active and "TARGET_QUERY = 1" in active


def test_report_md_describes_knight_report_4():
    """report.py renders knight.report/5, with isolation basis lines,
    the stand-in line, a by-design table per renderer and lint rule 9, and docs/report.md still said /3 is the renderer
    new reports take and stopped at rule 8. Failed before its fix."""
    from knight import report

    flat = " ".join((ROOT / "docs" / "report.md").read_text().split())
    # New reports moved to knight.report/6, and the started call line of section 7 to /7; the /5 sentences
    # below still hold for both, for knight.report/8, which writes the machine's places as fixed words, and for
    # knight.report/9, which adds the Request line of an exploit class finding, for knight.report/10,
    # for knight.report/11, which withholds what a person typed, for knight.report/12,
    # for knight.report/13, which goes by whose text a value is,
    # for knight.report/14, which says how much of what a scan asked got an answer, for knight.report/15, which says how
    # much of a range was called, for knight.report/16, which says when a browse did not look at all it was asked to,
    # for knight.report/17, which names a binary (M7), for knight.report/18, which says what came out of a package,
    # for knight.report/19, which prints five more lanes (M6),
    # and for knight.report/20, which reads how a stop's answer is signed.
    assert report.RENDERER == "knight.report/20"
    assert "`knight.report/3`, the renderer new reports take" not in flat
    sections = flat.split("## What each section holds", 1)[1].split("## The notes file", 1)[0]
    section4 = sections.split("**Section 4, findings.**", 1)[1].split("**Section 6,", 1)[0]
    section6 = sections.split("**Section 6,", 1)[1].split("**Section 7,", 1)[0]
    section7 = sections.split("**Section 7,", 1)[1].split("**Section 8,", 1)[0]
    for phrase in ("From `knight.report/5` on, in both tiers", "\"Isolation basis recorded by the call at audit chain entry N: <basis>.\"",
                   "(`ci_stand_in`)", f"\"{report.STAND_IN}\""):
        assert phrase in section4, phrase
    # The renderer section 6 names is the one new reports take, read from report.py:
    # the sentence said knight.report/7 after new reports had moved to /8.
    for phrase in ("`knight.report/3` or later reads a verifier's drop", f"(`{report.RENDERER}` is the renderer new reports take)",
                   "From `knight.report/5` on, each finding listed here also carries the isolation basis lines and the stand-in line"):
        assert phrase in section6, phrase
    assert "(`knight.report/7` is the renderer new reports take)" not in flat
    assert "the table and its SHA-256 are per renderer" in section7 and "`knight.report/1` to `knight.report/4` keep the table they printed" in section7
    lint = flat.split("## What lint checks", 1)[1].split("## Signing", 1)[0]
    assert "9. A report holds the stand-in line at least as many times as the report rendered again holds it" in lint
    assert "in section 4 or section 6" in lint
    assert "`golden-lab-5-full.md` and `golden-lab-5-sanitized.md` as `knight.report/5` does" in flat
    for name in ("golden-lab-5-full.md", "golden-lab-5-sanitized.md"):
        assert (ROOT / "tests" / "fixtures" / "report" / name).is_file(), name
    limits = flat.split("## Limits", 1)[1].split("## SARIF export", 1)[0]
    assert "`knight.report/5` (2026-11-12) adds the isolation basis lines and the stand-in line to sections 4 and 6" in limits


def test_report_md_describes_knight_report_6():
    """report.py renders knight.report/6, with the MITRE ATLAS line on MCP findings, the model relay line in
    section 3, the stdio and hosted model rows of the by-design table and keyed handles for the ai and scout lanes'
    public hashes. docs/report.md says each, under the section that prints it, and METRICS.md's source is
    knight.metrics/3."""
    from knight import report

    flat = " ".join((ROOT / "docs" / "report.md").read_text().split())
    assert "knight.report/6" in report.RENDERERS and report.RENDERER not in report.NO_AI
    assert "`knight.report/5` is the renderer new reports take" not in flat
    assert "(`knight.report/5` is the renderer new reports take)" not in flat
    sections = flat.split("## What each section holds", 1)[1].split("## The notes file", 1)[0]
    section3 = sections.split("**Section 3,", 1)[1].split("**Section 4,", 1)[0]
    section4 = sections.split("**Section 4, findings.**", 1)[1].split("**Section 6,", 1)[0]
    section7 = sections.split("**Section 7,", 1)[1].split("**Section 8,", 1)[0]
    assert "\"Model relay calls for a tool to provider P, model M, digest D: N calls.\"" in section3
    assert "\"MITRE ATLAS techniques: <ids>.\"" in section4 and "\"No MITRE ATLAS technique was recorded.\"" in section4
    assert "`knight.report/6` prints `BY_DESIGN_6`" in section7
    assert re.search(r"`knight\.report/12` to `/20` print `BY_DESIGN_12`", section7) and "signs in only with a test account the signed scope names" in section7
    assert [area for area, _reason in report.BY_DESIGN_12] == [area for area, _reason in report.BY_DESIGN_6]
    for area, _reason in report.BY_DESIGN_6[len(report.BY_DESIGN):]:
        assert area in section7, area
    assert "the evidence of a call of the ai lane" in flat and "the platform page hashes of a scout finding" in flat
    assert "`knight.metrics/3`" in flat and "`knight.metrics/2` document" not in flat
    limits = flat.split("## Limits", 1)[1].split("## SARIF export", 1)[0]
    assert "`knight.report/6` (2026-12-01) adds" in limits
    # Plan 9.4: the renderer paragraph says /6 lists the ai lane's findings and the renderers of report.NO_AI do not,
    # and section 4 says why an MCP finding states no k of n: its judge reads one second inventory.
    from knight.verify import mcp

    assert report.RENDERER not in report.NO_AI and "knight.report/5" in report.NO_AI
    assert "lists the ai lane's garak and PyRIT findings, which no renderer in `report.NO_AI` lists" in limits
    assert mcp.INVENTORIES == 1
    assert "An MCP finding states no k of n: its verdict rests on one second inventory of the server" in section4


def test_report_md_describes_knight_report_7():
    """knight.report/7 names each started call with no outcome at the head in section 7, and the
    activity log gives it a row of a status no call entry writes. docs/report.md says both, and that older reports
    render as before."""
    from knight import audit, defender, report

    flat = " ".join((ROOT / "docs" / "report.md").read_text().split())
    assert report.RENDERER == "knight.report/20" and report.NO_PLACES[-1] == "knight.report/7" and report.NO_OPEN_STARTS[-1] == "knight.report/6"
    section7 = flat.split("**Section 7,", 1)[1].split("**Section 8,", 1)[0]
    assert "from `knight.report/7` on, a \"Started, no outcome recorded at this head\" line" in section7
    assert "may have reached the target" in audit.NO_OUTCOME_WORDS and "`audit.no_outcome_starts`" in section7
    limits = flat.split("## Limits", 1)[1].split("## SARIF export", 1)[0]
    assert "`knight.report/7` (2026-12-12) adds the section 7 line" in limits and "byte for byte as before" in limits
    log = flat.split("**The activity log.**", 1)[1]
    assert f"`{defender.STARTED_NO_OUTCOME}`, a status no `call` entry writes" in log
    # An OSINT lookup's start is named as a lookup of its source, and is no row of the log.
    assert "an \"OSINT lookup of source\" line" in section7 and "may have reached its public source" in audit.NO_OUTCOME_LOOKUP_WORDS
    assert "the start of an OSINT lookup is no row" in log
    # A start records no profile, so the line is one for each target, lane and tool.
    assert "line, in both tiers, for each target, lane and tool with a `call_started` entry" in section7
    assert "for each target, lane, tool and profile with a `call_started` entry" not in section7


def test_no_doc_says_the_m3b_exit_is_met_before_its_exit_test_passes():
    """AGENTS.md ground rule 5 describes a capability as present only
    when its test passes in CI, and tests/test_m3b_exit.py has not yet passed in the CI lab job or on a Mac's knight-net,
    while the roadmap said the exit's first sentence is met. The words change once both runs
    are recorded. Failed before its fix."""
    row = next(line for line in (ROOT / "docs" / "roadmap.md").read_text().splitlines() if line.startswith("| M3b |"))
    assert "meets the first sentence" not in row
    # The CI half is recorded (the lab-3 job of 2026-12-03); the Mac knight-net half is not, so no page says the exit is met.
    assert ("The first sentence is built in its smallest form" in row
            and "has passed in the CI `lab-3` job (2026-12-03) and has not yet passed on a Mac's `knight-net`" in row)
    readme = " ".join((ROOT / "docs" / "what-runs-today.md").read_text().split())
    assert "its exit test, `tests/test_m3b_exit.py`, has passed in the CI `lab-3` job and not yet on a Mac's `knight-net`" in readme
    web = (ROOT / "docs" / "tools" / "web.md").read_text().splitlines()
    status = next(line for line in web if line.startswith("What is built, and how far it is tested:"))
    assert "ZAP `active` built with unit tests, and its live exit test has passed in the CI `lab-3` job and not yet on a Mac's `knight-net`" in status
    assert "ZAP `baseline` and `active`" not in status


def test_safety_md_says_which_calls_are_signed_only_and_what_a_replay_of_active_work_sends():
    """docs/SAFETY.md said a standing approval or an autonomous scope
    can run exploit class work, zap.active included, which the gate runs only with its own signed approval, and its
    replay row did not say that a replay of a zap.active finding resends an attack value. Failed before its fix."""
    flat = " ".join((ROOT / "docs" / "SAFETY.md").read_text().split())
    for phrase in ("Exploit class web work with the never-auto effect `data_change` or `credential_use`, such as `zap.active`, every replay of exploit class work, every `emulate` lane call that runs attack code on an emulation host, every exploit class call of a plan made from an adversary profile, and every capture class call are signed-only",
                   "no standing approval, autonomy level or `autonomy.allow_never_auto` entry covers them"):
        assert phrase in flat, phrase
    # A zap.active finding replays through the non-proxied replay.active profile, so its row carries this.
    effect = _safety_rows()["replay.active"][2]
    for phrase in ("A replay of a `zap.active` finding resends the attack value ZAP recorded in the query string", "exploit class",
                   "each of its three calls needs a signed approval of its own"):
        assert phrase in effect, phrase


def test_safety_md_says_what_each_nuclei_set_sends_as_the_list_holds_it():
    """The three nuclei rows count what each set sends, and only their lane, class, never-auto effect and rate were held. The counts are
    read from the image's own list, so a set that changes moves its row."""
    from knight import nuclei_list

    rows, held = _safety_rows(), nuclei_list.sets()
    count = {name: (len(templates), nuclei_list.requests(templates)) for name, templates in held.items()}
    assert f"{count['default-logins'][0]} of its makers' templates, at most {count['default-logins'][1]} requests" in rows["nuclei.default-logins"][2]
    assert f"{count['file-read'][0]} of its makers' templates, at most {count['file-read'][1]:,} GET requests" in rows["nuclei.file-read"][2]
    # The scan's numbers move with each release, so its row rounds them to a hundred.
    templates, requests = (int(round(n, -2)) for n in count["detect"])
    assert f"up to some {requests:,} plain reads (GET, HEAD or OPTIONS), from some {templates:,} templates" in rows["nuclei.detect"][2]
    assert sum(one.path.startswith("knight/") for one in held["detect"].values()) == 6 and "six of Knight's own" in rows["nuclei.detect"][2]


def test_maintenance_md_names_extra_builds_and_the_seccomp_key():
    """docs/maintenance.md said ZAP's active profile has no file, left
    the catalog's extra_builds out of the build rule and the field list, and never named the seccomp key check_repo
    requires of an exploit class profile. Failed before its fix."""
    flat = " ".join((ROOT / "docs" / "maintenance.md").read_text().split())
    assert "ZAP's `active` profile is classed `exploit` for the gate and has no file" not in flat
    assert "ZAP's `active` profile left the list when `profiles/web/zap.active.yaml` was written" in flat
    assert (ROOT / "profiles" / "web" / "zap.active.yaml").is_file()
    assert "neither the tool's wrapper folder, one of its `extra_builds`, nor its code folder" in flat
    catalog = flat.split("1. **Catalog entry.**", 1)[1].split("2. **Profile file.**", 1)[0]
    for phrase in ("Extra builds: a third-party tool with a second image Knight builds around it names that folder under `extra_builds`",
                   "holds no `tool.lock` of its own", "`check_extra_builds`"):
        assert phrase in catalog, phrase
    fields = flat.split("2. **Profile file.**", 1)[1].split("3. **Image.**", 1)[0]
    for phrase in ("`seccomp` is optional for most profiles and required for an exploit class one", "must run under `runc`",
                   "`sandbox/seccomp/<name>.remove`", "`scripts/make_seccomp.py`", "bound into `exec_sha256`"):
        assert phrase in fields, phrase


def test_maintenance_md_names_the_decision_d9_effects_rule_for_a_web_exploit_profile():
    """check_catalog refuses a runnable exploit class profile in lane web whose tool's never_auto
    and profile_never_auto row list neither data_change nor credential_use, unless WEB_EXPLOIT_UNSIGNED in
    scripts/check_repo.py names it with a reason, since decision D9 would leave it free to run unsigned. The catalog step
    of docs/maintenance.md, which an author adding such a profile reads, named neither the rule nor the list. Failed
    before its fix."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("check_repo_d9", ROOT / "scripts" / "check_repo.py")
    assert spec and spec.loader
    check_repo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check_repo)
    assert check_repo.WEB_EXPLOIT_UNSIGNED == {}
    assert "list the effect it has, or name it in WEB_EXPLOIT_UNSIGNED" in check_repo._web_exploit_unsigned("t", "p")
    flat = " ".join((ROOT / "docs" / "maintenance.md").read_text().split())
    catalog = flat.split("1. **Catalog entry.**", 1)[1].split("2. **Profile file.**", 1)[0]
    tags = catalog.split("- Never-auto tags:", 1)[1].split(" - ", 1)[0]
    assert ("A runnable exploit class profile in lane `web` must list `data_change` or `credential_use` there, in the "
            "tool's `never_auto` or its own `profile_never_auto` row, since decision D9 holds it to a signed approval of "
            "its own only through those effects") in tags
    assert "or be named in `scripts/check_repo.py` `WEB_EXPLOIT_UNSIGNED` with a line saying why it may run unsigned" in tags
    refused = catalog.split("- What the repo checker refuses:", 1)[1]
    assert ("a runnable exploit class profile in lane `web` that lists neither `data_change` nor `credential_use` and "
            "is not named in `WEB_EXPLOIT_UNSIGNED`, an entry of that list with no reason") in refused


def test_sql_and_seccomp_are_spelled_out_where_the_m3b_docs_use_them():
    """Every acronym is spelled out on first use, and the files that
    keep an Acronyms line list it there. SQL and seccomp came in with ZAP's active profile unexpanded. Failed before its
    fix."""
    for rel, words in (("docs/engineering/known-gaps.md", ["Structured Query Language (SQL)"]),):
        line = next(line for line in (ROOT / rel).read_text().splitlines() if line.startswith("Acronyms:"))
        for word in words:
            assert word in line, (rel, word)
    # The roadmap has no Acronyms line, so it spells each out where it first uses it.
    for rel, words in (("docs/what-runs-today.md", ["Structured Query Language (SQL)", "Secure Computing mode (seccomp)"]),
                       ("docs/roadmap.md", ["Structured Query Language (SQL)", "Secure Computing mode (seccomp)"]),
                       ("docs/SAFETY.md", ["Structured Query Language (SQL)"]),
                       ("containers/zap-active/README.md", ["Structured Query Language (SQL)"])):
        text = (ROOT / rel).read_text()
        for word in words:
            # The first use of the short form is the one inside its spelled out form.
            short = word.rsplit("(", 1)[1].rstrip(")")
            first = re.search(rf"\b{short}\b", text)
            assert word in text and first is not None and first.start() == text.index(word) + word.index(f"({short})") + 1, (rel, word)


def test_seccomp_readme_spells_out_zap_at_its_first_use():
    """sandbox/seccomp/README.md first wrote ZAP bare, in the paragraph on the removed calls, and spelled
    it out only later in the zap-active section. Failed before its fix."""
    text = (ROOT / "sandbox/seccomp" / "README.md").read_text()
    word = "Zed Attack Proxy (ZAP)"
    first = re.search(r"\bZAP\b", text)
    assert first is not None and first.start() == text.index(word) + word.index("(ZAP)") + 1
    assert text.count(word) == 1
    assert "The ZAP active image (`containers/zap-active/`) runs under `zap-active.json`." in text


def test_seccomp_readme_says_no_profile_that_names_a_file_here_adds_a_capability_back():
    """sandbox/seccomp/README.md says no profile
    that names a file here adds a capability back, each saying `capabilities: []`, and nothing held it, since
    src/knight/profile.py refuses a capability only to a broker, credential or proxy profile."""
    import yaml

    flat = " ".join((ROOT / "sandbox/seccomp" / "README.md").read_text().split())
    assert ("no profile that names a file here, from the Zed Attack Proxy (ZAP) active profile to nuclei's three, adds a "
            "capability back (each says `capabilities: []`), so they are refused already") in flat
    named = {}
    for path in sorted((ROOT / "profiles").glob("*/*.yaml")):
        data = yaml.safe_load(path.read_text())
        if "seccomp" in data:
            named[path.relative_to(ROOT).as_posix()] = data.get("capabilities", "none named")
    assert {"profiles/web/zap.active.yaml", "profiles/infra/nuclei.detect.yaml", "profiles/infra/nuclei.file-read.yaml"} <= set(named)
    assert {path: caps for path, caps in named.items() if caps != []} == {}


def test_maintenance_md_requires_a_seccomp_key_of_a_profile_that_takes_a_finding():
    """check_repo.check_seccomp holds a profile that takes a finding to the seccomp floor
    whatever its own class, since the gate classes its replay of exploit work exploit. The profile file fields of
    docs/maintenance.md still said the key is required of an exploit class profile alone. Failed before its fix."""
    flat = " ".join((ROOT / "docs" / "maintenance.md").read_text().split())
    fields = flat.split("2. **Profile file.**", 1)[1].split("3. **Image.**", 1)[0]
    assert ("`seccomp` is optional for most profiles and required for an exploit class one and for one that takes a "
            "`finding` input, whose replay of exploit work the gate classes exploit") in fields
    assert ("removes at least `ptrace`, `process_vm_readv` and `process_vm_writev` "
            "(`scripts/check_repo.py` `SECCOMP_FLOOR`)") in fields


def test_zap_readme_says_which_edits_move_which_tag():
    """containers/zap/README.md said an edit to its folder moves both image
    tags, and only harden.py is staged into containers/zap-active/ (images.STAGED), so an edit to any other file there moves
    knight-zap's tag alone. Failed before its fix."""
    from knight import images

    flat = " ".join((ROOT / "containers/zap" / "README.md").read_text().split())
    assert "and an edit here moves both tags" not in flat
    assert "an edit to harden.py moves both tags; an edit to any other file in this folder moves only knight-zap's" in flat
    assert images.STAGED["zap-active"] == (("harden.py", "zap"),)
    assert set(images.STAGED) == {"zap-active", "stealth"}


def test_zap_readme_says_the_active_image_keeps_oast_as_a_dependency_and_check_reads_add_on_level_dependencies_only(
        tmp_path, monkeypatch):
    """containers/zap/README.md's active image paragraph still put out-of-band
    callbacks on the keep-out list, and its harden.py row did not name the dependency check. The paragraph says the
    active mode keeps oast-beta-0.26.0.zap as a declared dependency of ascanrules, held inert by the wrapper's checks,
    in a set of its own off the keep-out list; the row says check fails on an unmet declared dependency in both modes.
    Failed before its fix.

    The row then said check reads every declared dependency. harden.py dependency_problems reads the
    add-on level ones alone, and a dependency one of an add-on's extensions declares is not checked: ascanrules'
    payloader declares custompayloads, which is not kept, and ZAP leaves that extension unloaded. The row says so, and
    the synthetic add-ons below hold harden.py to it. Failed before its fix."""
    import importlib.util
    import sys
    import zipfile

    flat = " ".join((ROOT / "containers/zap" / "README.md").read_text().split())
    para = flat.split("The active image is built from", 1)[1].split("To move to a new ZAP release", 1)[0]
    for phrase in ("`oast-beta-0.26.0.zap`, which `ascanrules` declares as a dependency",
                   "held inert by the wrapper's checks", "`../zap-active/active.py`", "this image never keeps it",
                   "`oast` has moved from the keep-out list to a set of its own (`ACTIVE_DEPENDENCIES`"):
        assert phrase in para, phrase
    assert "out-of-band callbacks" not in para
    row = next(line for line in (ROOT / "containers/zap" / "README.md").read_text().splitlines() if line.startswith("| `harden.py` |"))
    assert ("In both modes `check` also fails when a kept add-on declares an add-on level dependency on an add-on the "
            "image does not keep, or keeps at a version outside the declared range") in row
    flat_row = " ".join(row.split())
    assert ("`check` reads add-on level dependencies only: a dependency declared by one of an add-on's extensions is "
            "not checked") in flat_row
    assert ("the payloader extension of `ascanrules` declares `custompayloads`, which neither image keeps, and ZAP "
            "leaves that extension unloaded") in flat_row
    assert "declares a dependency on an add-on" not in flat_row
    # What the README says is what harden.py holds. It loads with no bytecode written, since a __pycache__ in containers/zap/ would
    # fail the image build's check of its folder.
    spec = importlib.util.spec_from_file_location("zap_harden_for_docs", ROOT / "containers/zap" / "harden.py")
    assert spec and spec.loader
    harden = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(harden)
    finally:
        sys.dont_write_bytecode = before
    assert "oast" in harden.ACTIVE_DEPENDENCIES and "oast" not in harden.KEEP_OUT
    assert "oast-beta-0.26.0.zap" in harden.ACTIVE_ADDONS and "oast-beta-0.26.0.zap" not in harden.ADDONS
    kept = {harden.addon_id(f) for f in harden.ACTIVE_ADDONS} | {harden.addon_id(f) for f in harden.ADDONS}
    assert "custompayloads" not in kept
    # An add-on whose extension needs custompayloads passes check; the same need at add-on level fails it.
    for name, xml, failing in (
            ("ascanrules-release-84.zap",
             "<zapaddon><version>84</version><extensions><extension><classname>x.Payloader</classname><dependencies>"
             "<addons><addon><id>custompayloads</id></addon></addons></dependencies></extension></extensions></zapaddon>",
             False),
            ("ascanrules-release-85.zap",
             "<zapaddon><version>85</version><dependencies><addons><addon><id>custompayloads</id></addon></addons>"
             "</dependencies></zapaddon>",
             True)):
        plugins = tmp_path / name
        plugins.mkdir()
        with zipfile.ZipFile(plugins / name, "w") as z:
            z.writestr("ZapAddOn.xml", xml)
        monkeypatch.setattr(harden, "PLUGINS", str(plugins))
        problems = harden.dependency_problems()
        assert bool(problems) is failing, problems
        assert all("custompayloads" in p for p in problems)


def test_readme_signs_the_exploit_approval_under_a_knight_net_scope():
    """The README's exploit approval example checked a ZAP
    active call under /tmp/lab.yaml, which names no web_daemon, so the gate refuses it however it is approved; and it did
    not show the daemon line knight gate check prints after its allow. Failed before its fix."""
    import yaml

    from knight import cli

    text = (ROOT / "docs" / "what-runs-today.md").read_text()
    example = text.split("An exploit class call also needs an approval for that exact call.", 1)[1].split("`knight doctor` checks", 1)[0]
    block = example.split("```sh", 1)[1].split("```", 1)[0]
    assert "~/knight-lab/lab.yaml" not in block
    added = "  web_daemon: knight-net\n"
    assert f"cp examples/scope/lab.yaml ~/knight-lab/net.yaml\necho '{added.rstrip()}' >> ~/knight-lab/net.yaml\nknight scope sign ~/knight-lab/net.yaml --key ~/knight-lab/operator.key\n" in block
    for line in ("knight approve --scope ~/knight-lab/net.yaml --key ~/knight-lab/operator.key --call /tmp/exploit.json --out ~/knight-lab/approval.json",
                 "knight gate check --scope ~/knight-lab/net.yaml --pub ~/knight-lab/operator.pub --call /tmp/exploit.json --approval ~/knight-lab/approval.json"):
        assert line in block, line
    # The line the example adds makes the lab scope one that names knight-net, and the README quotes the daemon line.
    doc = yaml.safe_load((ROOT / "examples" / "scope" / "lab.yaml").read_text() + added)
    assert doc["scope"]["web_daemon"] == "knight-net"
    assert f"`{cli.DRY_NET_UNCHECKED.strip()}`" in " ".join(example.split())


def test_runtime_md_names_the_seccomp_profile_exploit_class_work_runs_under_on_knight_net():
    """Section 12 of docs/runtime.md said knight-net's runc
    layer has the limits and the guard every lane call has, and its R1 row said a seccomp profile per lane is a later pull
    request, while ZAP's active profile already runs under sandbox/seccomp/zap-active.json, bound into exec_sha256. Failed before
    its fix."""
    from knight import profile

    runtime = (ROOT / "docs" / "runtime.md").read_text()
    twelve = runtime.split("## 12. knight-net", 1)[1]
    row = next(line for line in twelve.splitlines() if line.startswith("| Docker's `runc` per call, under a rootless daemon |"))
    for phrase in ("An exploit class profile runs under its own seccomp profile from `sandbox/seccomp/`",
                   "ZAP's `active` profile under `sandbox/seccomp/zap-active.json`, which is Docker's default less `ptrace`, `process_vm_readv`, "
                   "`process_vm_writev`, `kcmp` and `perf_event_open`", "its SHA-256 bound into `exec_sha256`"):
        assert phrase in row, phrase
    r1 = next(line for line in twelve.splitlines() if line.startswith("| R1 |")).split(" | ")[2]
    assert "an exploit class profile runs under its own seccomp profile (ZAP's `active` under `sandbox/seccomp/zap-active.json`)" in r1
    assert r1.index("sandbox/seccomp/zap-active.json") < r1.index("is a later pull request")
    assert profile.load("web", "zap", catalog_profile="active").seccomp == "zap-active"
    removed = (ROOT / "sandbox/seccomp" / "zap-active.remove").read_text().split()
    assert {"ptrace", "process_vm_readv", "process_vm_writev", "kcmp", "perf_event_open"} <= set(removed)


def test_runtime_md_and_web_md_say_a_replay_runs_under_its_own_seccomp_profile():
    """Section 12 of docs/runtime.md said a replay of exploit class work runs the verify class replay profile, which named no
    seccomp profile, under Docker's default. The replay profile now names sandbox/seccomp/replay.json, so section 12, its
    R1 row and the replay section of docs/tools/web.md say every replay runs under it. Failed before its fix: they said
    Docker's default."""
    from knight import profile

    twelve = (ROOT / "docs" / "runtime.md").read_text().split("## 12. knight-net", 1)[1]
    row = next(line for line in twelve.splitlines() if line.startswith("| Docker's `runc` per call, under a rootless daemon |"))
    r1 = next(line for line in twelve.splitlines() if line.startswith("| R1 |")).split(" | ")[2]
    said = "every replay, a replay of exploit class work among them, runs the verify class `replay` profile under `sandbox/seccomp/replay.json`"
    assert said.lower() in row.lower() and said.lower() in r1.lower()
    for text in (row, r1):
        assert "names no seccomp profile" not in text and "under Docker's default;" not in text
    assert "a seccomp profile per lane for every other profile is a later pull request" in r1
    assert "that replay" not in r1
    replay = (ROOT / "docs" / "tools" / "web.md").read_text().split("### Free verification: replay", 1)[1].split("\n### ", 1)[0]
    assert ("**Container.** Every replay call runs under the seccomp profile `sandbox/seccomp/replay.json`, Docker's default less "
            "`ptrace`, `process_vm_readv`, `process_vm_writev`, `kcmp` and `perf_event_open`") in replay
    assert profile.load("web", "replay", catalog_profile="request").seccomp == "replay"


REPLAY_RULE = ("A replay of exploit work is exploit class (`call_class`) and signed-only (`exploit_source_replay`, `signed_only`): "
               "each call needs its own signed approval, which no standing approval, autonomy level, `allow_never_auto` entry or plan "
               "covers, and it runs only on knight-net under the daemon rule, with a rootless runtime or `--allow-rootful`")


def test_the_replay_rows_say_a_replay_of_exploit_work_runs_on_its_own_signed_approval():
    """The threat model, the architecture's class table
    and the tools page's class table said the gate allows a replay only of recon or scan work and that a replay of
    anything above scan class waits for M3b, while replay_ok accepts exploit work and the gate runs a replay of it only
    as signed-only exploit class work on knight-net. Failed before its fix."""
    rego = (ROOT / "policy" / "gate.rego").read_text()
    assert 'replay_ok if replay_source_class in {"recon", "scan", "exploit"}' in rego
    assert "signed_only if exploit_source_replay" in rego
    replay_tests = (ROOT / "policy" / "gate_replay_test.rego").read_text()
    threat = next(line for line in (ROOT / "docs" / "threat-model.md").read_text().splitlines()
                  if line.startswith("| Elevation of privilege | A verifier resends exploit payloads"))
    assert "the gate allows a replay of recon, scan or exploit work (`replay_ok`)" in threat and REPLAY_RULE in threat
    for name in ("test_a_signed_replay_of_zap_active_on_knight_net_is_allowed", "test_an_unsigned_replay_of_zap_active_is_refused_with_its_reason",
                 "test_a_standing_approval_never_covers_a_replay_of_exploit_work", "test_no_autonomy_level_covers_a_replay_of_exploit_work",
                 "test_a_replay_of_exploit_work_on_lanes_is_refused_by_the_daemon_rule"):
        assert f"`{name}`" in threat and f"\ntest_{name.removeprefix('test_')} if {{" in replay_tests, name
    assert "`test_a_caller_cannot_set_replay_of`" in threat and "def test_a_caller_cannot_set_replay_of(" in (ROOT / "tests" / "test_run.py").read_text()
    arch = next(line for line in (ROOT / "docs" / "architecture.md").read_text().splitlines()
                if line.startswith("| `recon`, `scan`, `analyze`, `verify` |"))
    assert "`replay_of` naming recon, scan or exploit work (`replay_ok`)" in arch and REPLAY_RULE in arch
    verify = next(line for line in (ROOT / "docs" / "tools" / "README.md").read_text().splitlines() if line.startswith("| verify |"))
    cells = [c.strip() for c in verify.strip("|").split("|")]
    assert "recon, scan or exploit work" in cells[1]
    for phrase in ("No for a replay of recon or scan work; a replay of exploit work needs a signed approval per call",
                   "exploit class (`call_class`) and signed-only (`exploit_source_replay`, `signed_only`)",
                   "no standing approval, autonomy level, `allow_never_auto` entry or plan covers it",
                   "runs only on knight-net under the daemon rule, with a rootless runtime or `--allow-rootful`"):
        assert phrase in cells[2], phrase
    # No current page says the replay of exploit work waits for M3b; decision records keep their dated entries.
    pages = [ROOT / "README.md", ROOT / "docs/engineering/known-gaps.md", *(p for p in (ROOT / "docs").rglob("*.md") if "decisions" not in p.parts)]
    for page in pages:
        flat = " ".join(page.read_text().split())
        assert "waits for M3b" not in flat, page.relative_to(ROOT)
        assert "allows a replay only of recon or scan work" not in flat, page.relative_to(ROOT)


SIGNED_ONLY = ("exploit class web work with the never-auto effect `data_change` or `credential_use`, such as ZAP's `active` profile, "
               "every replay of exploit class work, every `emulate` lane call that runs attack code on an emulation host, every exploit class profile of nuclei, today `default-logins`, `file-read` and `kev-verify`, "
               "every exploit class call of the sign-in walk, "
               "every exploit class call of a plan made from an adversary profile, and every capture class call run only "
               "on their own signed approval (per call or from a signed plan batch), "
               "and a disguised call, such as `web/stealth/crawl`, only on an approval typed for that one call, never from a plan or a "
               "plan batch; "
               "no standing approval, autonomy level or `allow_never_auto` entry covers them (`signed_only` in `policy/gate.rego`")


def _signed_only_places():
    """Each place that says what runs without a signature per call, by page, as (name, text)."""
    arch = (ROOT / "docs" / "architecture.md").read_text()
    lines = arch.splitlines()
    prompts = arch.split("### Reducing approval prompts", 1)[1]
    yield "architecture exploit row", next(line for line in lines if line.startswith("| `exploit` | No |"))
    yield "architecture never-auto paragraph", next(line for line in lines if line.startswith("What runs without asking is fixed by risk class"))
    yield "architecture prompts item 1", next(line for line in prompts.splitlines() if line.startswith("1. **Standing approvals in the scope.**"))
    yield "architecture prompts item 3", next(line for line in prompts.splitlines() if line.startswith("3. **Autonomy level in the scope"))
    tools = (ROOT / "docs" / "tools" / "README.md").read_text().splitlines()
    yield "tools exploit row", next(line for line in tools if line.startswith("| exploit |"))
    yield "tools paragraph", next(line for line in tools if line.startswith("A signed approval covers one exact call"))
    decides = (ROOT / "docs" / "how-knight-decides.md").read_text().splitlines()
    yield "how-knight-decides row", next(line for line in decides if line.startswith("| Whether an exploit or capture step runs |"))
    yield "how-knight-decides step 4", next(line for line in decides if line.startswith("4. **Approve.**"))
    threat = (ROOT / "docs" / "threat-model.md").read_text().splitlines()
    yield "threat model approvals row", next(line for line in threat if line.startswith("| Approvals |"))
    yield "threat model exploit row", next(line for line in threat if line.startswith("| Elevation of privilege | Exploit or capture step without a person's decision |"))
    grc = (ROOT / "docs" / "grc.md").read_text().splitlines()
    yield "grc standing approval row", next(line for line in grc if line.startswith("| Standing approval |"))
    yield "grc R7", next(line for line in grc if line.startswith("| R7 |"))
    yield "grc R31", next(line for line in grc if line.startswith("| R31 |"))


def test_every_page_that_says_what_runs_unsigned_names_the_signed_only_exception():
    """The pin on docs/SAFETY.md's signed-only sentence,
    extended to the architecture, the tools page, how Knight decides, the threat model and the GRC register, each of which
    said a standing approval or level autonomous runs exploit class work with no word of the calls signed_only keeps
    from them. Failed before its fix."""
    rego = (ROOT / "policy" / "gate.rego").read_text()
    assert "signed_only if exploit_source_replay" in rego and "signed_only if d9_signed_only" in rego and "signed_only if nuclei_exploit" in rego and "signed_only if capture_call" in rego
    # The disguised crawl is the third signed-only kind, and no batch approves it.
    assert "signed_only if disguised_call" in rego and "not disguised_from_batch" in rego
    assert 'e in {"data_change", "credential_use"}' in rego
    # The third rule, for an emulate call on a host.
    assert "signed_only if emulate_host_call" in rego
    # The others are nuclei's, the capture lane's, an actor's exploit step and the sign-in walk's; a page that lists fewer kinds fails here.
    assert "signed_only if actor_exploit_step" in rego and "signed_only if oidcflow_exploit" in rego and rego.count("\nsigned_only if ") == 8
    for name, text in _signed_only_places():
        flat = " ".join(text.split())
        assert SIGNED_ONLY in flat, name
        assert "scope.md#autonomy-and-never-auto-effects" in flat, name
    # The two pages that say it in words of their own name the walk too.
    safety = " ".join((ROOT / "docs" / "SAFETY.md").read_text().split())
    assert "and so is every exploit class call of the sign-in walk, today `oidcflow.flow`" in safety
    scope_md = " ".join((ROOT / "docs" / "scope.md").read_text().split())
    assert "Every exploit class call of the sign-in walk is signed-only the same way, today `identity/oidcflow/flow`" in scope_md
    listed = scope_md.split("the one capture class profile is `capture/tshark`. ", 1)[1].split(" are signed-only (see", 1)[0]
    assert all(f"`{name}`" in listed for name in ("web/signin/seed", "identity/oidcflow/flow", "capture/tshark", "web/stealth/crawl"))


def test_web_md_says_each_zap_image_allows_its_own_wrapper_alone():
    """containers/zap/harden.py allows each image its own wrapper and the shared
    harden.py, so the baseline's check names active.py as a program outside its list and the active image's names
    baseline.py. docs/tools/web.md said the active image kept the baseline's program list. Failed before its fix."""
    import importlib.util
    import sys

    spec = importlib.util.spec_from_file_location("harden_for_docs_truth", ROOT / "containers/zap" / "harden.py")
    harden = importlib.util.module_from_spec(spec)
    # No bytecode beside it: a __pycache__ in containers/zap/ is a build folder file the image hash leaves out, and every call refuses it.
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(harden)
    finally:
        sys.dont_write_bytecode = before
    for mode, other in (("baseline", "active"), ("active", "baseline")):
        assert harden.ALLOWED_PROGRAMS[mode].match(f"/opt/knight/{mode}.py") and harden.ALLOWED_PROGRAMS[mode].match("/opt/knight/harden.py")
        assert not harden.ALLOWED_PROGRAMS[mode].match(f"/opt/knight/{other}.py")
    section = (ROOT / "docs" / "tools" / "web.md").read_text(encoding="utf-8").split("**What runs on knight-net: the `active` profile.**", 1)[1]
    section = section.split("\n\n", 1)[0]
    assert "same two lists" not in section and "The program list is the baseline's." not in section
    assert ("The program list is the baseline's with the image's own wrapper, `/opt/knight/active.py`, in place of `baseline.py`, and each "
            "image's check names the other's wrapper as a program outside its list (`ALLOWED_PROGRAMS` in `containers/zap/harden.py`).") in section


def test_ci_md_and_sarif_say_the_other_source_note_counts_only_what_would_otherwise_be_a_result():
    """sarif.document counts a finding from other work only when it
    would otherwise be a result: verified in section 4, or in section 6 a candidate whose latest verdict is inconclusive, a fixed
    finding a later scan reported again or, from knight.report/14 on, a finding not shown fixed. docs/ci.md said such a finding is
    counted verified or not, and the sarif module docstring said every one is counted. Failed before its fix."""
    from knight import sarif

    ci = (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
    row = next(line for line in ci.splitlines() if line.startswith("| Findings from other work |"))
    left = next(line for line in ci.splitlines() if line.startswith("Left out: "))
    when = ("verified in section 4, or in section 6 a candidate whose latest verdict is inconclusive, a fixed finding a later scan "
            "reported again or a finding not shown fixed")
    assert when in row and when in left and when in sarif.__doc__.replace("\n", " ")
    assert "verified or not" not in left
    assert ("like a baseline finding, a dropped one or a candidate with any other latest verdict is left out with no count"
            in left)
    assert "counts it only when it would otherwise be a result" in ci


def test_web_md_shows_no_recorded_hash_in_its_active_dry_run_example():
    """The zap/active dry-run example printed hash prefixes recorded
    before later commits moved the zap-active image, so the example drifted with every edit to containers/zap/ or containers/zap-active/.
    Each hash line now holds a placeholder. Failed before its fix."""
    web = (ROOT / "docs" / "tools" / "web.md").read_text(encoding="utf-8")
    lead = next(line for line in web.splitlines() if line.startswith("A dry run under a scope naming `web_daemon: knight-net`"))
    assert "the hashes are cut here" not in lead
    example = web.split("call 0: web/zap/active on juice-shop.lab.test\n", 1)[1].split("```", 1)[0]
    assert "  args_sha256: <64 hexadecimal characters>\n" in example and "  exec_sha256: <64 hexadecimal characters>\n" in example
    assert not re.search(r"[0-9a-f]{8}", example)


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


def test_the_control_count_is_a_fact_and_no_count_derived_from_it_stands_unmarked():
    """The number of control sends was written by hand in four places (verify.web.CONTROLS,
    parse.REPLAY_CONTROLS, replay.MAX_CONTROLS and the replay profile's inputs.controls.max), and web.md wrote "four
    requests" as plain text right before a replay_sends marker, so a change to the sends would leave "four" wrong.
    The count is the replay_controls fact with its copies, and the page marks both numbers it adds. Failed before its
    fix: config/facts.yaml had no replay_controls."""
    import yaml

    facts = yaml.safe_load((ROOT / "config/facts.yaml").read_text())["facts"]
    fact = facts["replay_controls"]
    assert fact["source"] == {"python": "src/knight/verify/web.py", "name": "CONTROLS"}
    assert fact["copies"] == [{"python": "src/knight/parse.py", "name": "REPLAY_CONTROLS"},
                              {"python": "containers/replay/replay.py", "name": "MAX_CONTROLS"},
                              {"yaml": "profiles/web/replay.request.yaml", "path": "inputs.controls.max"}]
    web = (ROOT / "docs" / "tools" / "web.md").read_text()
    assert "four requests instead of three<!--fact:replay_sends-->" not in web and "and four when ordinal 1" not in web
    assert "and one<!--fact:replay_controls--> more when ordinal 1 carries the control send" in web
    assert "0, or at most one<!--fact:replay_controls-->; default 0" in web
    control = next(p for p in web.split("\n\n") if p.startswith("**The control send.**"))
    assert "one<!--fact:replay_controls--> request more" in control and "three<!--fact:replay_sends--> sends" in control
    assert not re.search(r"\bfour\b", control)


def test_web_md_marks_the_control_bound_it_refuses_above():
    # The Inputs paragraph refused a `controls` "above 1" as plain text, so a change to
    # the replay_controls fact would leave the bound it states wrong while facts.py --check passed.
    web = (ROOT / "docs" / "tools" / "web.md").read_text()
    inputs = next(p for p in web.split("\n\n") if p.startswith("**Inputs.**") and "`controls`" in p)
    assert "is above 1" not in inputs
    assert "whose `controls` is above one<!--fact:replay_controls-->, whatever the profile's bound" in inputs


def test_web_md_names_the_work_a_moved_finding_reads_its_alert_from():
    # findings._read moves MOVED_FIELDS with found_by, so a finding both scans
    # report reads the alert of the work that judges it, whichever ran first, and the active profile bullet says so.
    from knight import findings

    assert findings.MOVED_FIELDS == ("found_by", "title", "severity", "evidence_excerpt", "attack")
    web = (ROOT / "docs" / "tools" / "web.md").read_text()
    (bullet,) = [line for line in web.splitlines() if "it is named the work of the first of them" in line]
    assert ("The finding then carries that work's alert, its title, ZAP risk and confidence, evidence and attack "
            "(`findings.MOVED_FIELDS`), so its row reads the evidence of the work that judges it, and the order the "
            "scans ran in changes none of them.") in bullet, bullet


def test_web_md_names_the_control_path_skip_and_the_control_send_refusal():
    """verify.web.replayable skips a finding of a row that reads the body when its query does
    not hold the parameter ZAP named exactly once with a value, and run.replay_request refuses a call with controls 1
    for a finding that takes no control send. The "Not replayable." paragraph left the skip out, the control send
    paragraph named only a parameter missing from the query, and the "Inputs." refusals left the refusal out. Failed
    before its fix."""
    from knight.verify import web as verify_web

    # The three ways a request has no control path, each of which the page now covers in one phrase.
    assert verify_web.control_path("/s?q=1", "x") is None and verify_web.control_path("/s?q=1&q=2", "q") is None
    assert verify_web.control_path("/s?q=", "q") is None and verify_web.control_path("/s?q=1", "q") == "/s?q="
    page = (ROOT / "docs" / "tools" / "web.md").read_text()
    paragraphs = page.split("\n\n")
    skip = next(p for p in paragraphs if p.startswith("**Not replayable.**"))
    assert ("when its row reads the body and its request holds no parameter ZAP named exactly once with a value to "
            "empty, so no control send can be built") in skip
    control = next(p for p in paragraphs if p.startswith("**The control send.**"))
    assert "A finding whose parameter is not in its path's query string has no control" not in control
    assert ("A finding whose query does not hold the parameter ZAP named exactly once with a value to empty has no "
            "control") in control
    inputs = next(p for p in paragraphs if p.startswith("**Inputs.** `finding`"))
    assert ("when the call sets `controls` to 1 for a finding that takes no control send, since its row reads no body "
            "or its request has no attacked parameter with a value to leave empty") in inputs


def test_how_knight_decides_plans_a_needs_signature_refusal_for_rule_candidates_only():
    """plan.preflight plans a candidate the gate refuses with needs_signature only when it is the
    planner's own; an advisor candidate that needs a signature goes to refused_advisor with ADVISED_NEEDS_SIGNATURE as
    its first reason. docs/how-knight-decides.md said every such candidate is planned, in the preflight bullet and in
    the advisor limits paragraph. Failed before its fix."""
    from knight import plan

    assert plan.ADVISED_NEEDS_SIGNATURE == "the advisor may not propose work that needs a signature"
    lines = (ROOT / "docs" / "how-knight-decides.md").read_text().splitlines()
    preflight = next(line for line in lines if line.startswith("- **The gate is asked first.**"))
    assert ("when the gate reports `needs_signature` for a rule candidate, every check it makes before the address is "
            "resolved passed except the approval, so the candidate is planned") in preflight
    assert ("An advisor candidate the gate reports as `needs_signature` is dropped to `refused_advisor` instead, first "
            "reason \"the advisor may not propose work that needs a signature\" (`ADVISED_NEEDS_SIGNATURE` in "
            "`src/knight/plan.py`)") in preflight
    limits = next(line for line in lines if line.startswith("**The advisor's limits.**"))
    assert ("a proposal the gate refuses is dropped and recorded, and so is one that needs only a signature, with the "
            "reason \"the advisor may not propose work that needs a signature\", since a proposed job is never queued for "
            "your signature") in limits
    step = next(line for line in lines if line.startswith("5. **The gate is asked first.**"))
    assert "unless the only thing missing is your signature on a rule candidate" in step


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
        "([known-gaps.md](engineering/known-gaps.md#known-gaps)).",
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
        "([known-gaps.md](engineering/known-gaps.md#known-gaps)).",
        # The failed-rows refusal whose `call` entry is unwritten too.
        "When that call's own `call` entry cannot be written either, nothing refuses the next call on that daemon once "
        "the rows pass, and the error `knight run` prints for the call gives its reasons and names the daemon and the "
        "recreate.",
        "The daemon id is the one the guest reports for its own daemon, so the stamp and the chain catch the operator's "
        "mistakes, and the profile on the Mac carries the boundary.",
        "A call that ends `unstopped` on knight-net's daemon prints on the terminal of `knight run` the record's "
        "`cleanup` text when it has one, the daemon, and that a guard or container of the call may still stand and "
        "that this daemon takes no further call until it is recreated with `sandbox/vm/knight-net.sh delete`, then `create`, "
        "`build` and `start`.",
        "Its exit status is unchanged, so a done call exits 0 ([known-gaps.md](engineering/known-gaps.md#known-gaps)).",
    ):
        assert sentence in flat, f"the knight-net section does not say {sentence!r}"
    # The command the docs name is the one the run loop's reasons and the terminal give.
    assert run.NET_RECREATE == "recreate it with sandbox/vm/knight-net.sh delete, create, build and start"


def _crawler_exit() -> tuple[int, str]:
    """The crawler's exit for a crawl that reached nothing and the line it writes to stderr, read from crawl.py's text,
    since importing it needs Scrapling and would leave bytecode in the image build folder."""
    source = (ROOT / "containers/crawler" / "crawl.py").read_text()
    code = re.search(r"\nNOT_REACHED = (\d+)\n", source)
    line = re.search(r'\n {8}print\("([^"]+)", file=sys\.stderr\)\n {8}return NOT_REACHED\n', source)
    assert code and line, "crawl.py no longer sets NOT_REACHED or writes its stderr line where this test reads them"
    return int(code.group(1)), line.group(1)


def test_the_crawler_docs_say_a_crawl_that_reaches_nothing_fails_with_exit_4():
    """Z-empty-scan: docs/tools/web.md and containers/crawler/README.md say a crawl whose seeds got no HTTP status fails with exit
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
    readme = (ROOT / "containers/crawler" / "README.md").read_text()
    for page, text in (("docs/tools/web.md", web), ("containers/crawler/README.md", readme)):
        found = [p for p in text.split("\n\n") if "reaches nothing" in p]
        assert len(found) == 1, f"{page}: {len(found)} paragraphs say what a crawl that reaches nothing does"
        paragraph = found[0]
        for phrase in (f"exits {code}", reason, "failed call", "in words yet", '`"reached": false`', "an HTTP status other than 429, 502, 503 or 504",
                       "a 404 or a 500 included", "whatever the discovery files answered", "one page and no links is reached", "fails to connect",
                       "times out before a status line"):
            assert phrase in paragraph, f"{page}: the paragraph on a crawl that reaches nothing does not say {phrase!r}"
    # The tool page names the stderr line the evidence keeps and the failure cap the exit counts toward.
    [paragraph] = [p for p in web.split("\n\n") if "reaches nothing" in p]
    for phrase in (f"`{stderr}`", "evidence", "`tool_exit`", "`web.first-crawl`", '`"reached": true`'):
        assert phrase in paragraph, f"docs/tools/web.md: the paragraph on a crawl that reaches nothing does not say {phrase!r}"


# The timeouts stop never skips a seed, so a site that stalls on its discovery files is still asked for its home
# page, at the cost of one more request timeout: the sentence each crawler doc carries.
EVERY_SEED_SENT = ("Three timeouts in a row stop the crawl only once every seed has been sent",
                   "a site that stalls on its discovery files is still asked for `/`",
                   "one more request timeout, 20 seconds at most", "Only the crawl's own deadline can stop it before every seed is sent")


def _seeds_and_timeouts() -> tuple[list[str], int]:
    """The seed paths in the order the crawl sends them and the timeouts in a row that stop it, read from crawl.py's
    text."""
    source = (ROOT / "containers/crawler" / "crawl.py").read_text()
    seeds = re.search(r"\nSEEDS = \(([^)]*)\)\n", source)
    stop = re.search(r"\nMAX_TIMEOUTS = (\d+)\n", source)
    assert seeds and stop, "crawl.py no longer sets SEEDS or MAX_TIMEOUTS where this test reads them"
    return re.findall(r'"([^"]+)"', seeds.group(1)), int(stop.group(1))


def test_the_crawler_docs_say_the_timeouts_stop_never_skips_the_home_page():
    """The crawl sends its three discovery files before `/` (docs/lessons.md T5), and three timeouts in a row stop it
    only once every seed has been sent, so a site that stalls on those files is still asked for `/`, at the cost of one
    more request timeout. crawl.py's docstring, docs/tools/web.md and containers/crawler/README.md say so; the seed order and the
    count are read from crawl.py."""
    order, stop = _seeds_and_timeouts()
    assert stop == 3 and order.index("/") == 3, (order, stop)
    source = (ROOT / "containers/crawler" / "crawl.py").read_text()
    docstring = " ".join(source.split('"""', 2)[1].split())
    for phrase in ("no seed the crawl sent got one", "MAX_TIMEOUTS timeouts in a row stop the crawl only once every seed has had its answer or its error",
                   "one more request timeout (20 seconds at most)"):
        assert phrase in docstring, f"containers/crawler/crawl.py: the docstring does not say {phrase!r}"
    web = (ROOT / "docs" / "tools" / "web.md").read_text().split("### Scrapling", 1)[1].split("\n### ", 1)[0]
    readme = (ROOT / "containers/crawler" / "README.md").read_text()
    for page, text in (("docs/tools/web.md", web), ("containers/crawler/README.md", readme)):
        [paragraph] = [" ".join(p.split()) for p in text.split("\n\n") if "reaches nothing" in p]
        for phrase in EVERY_SEED_SENT:
            assert phrase in paragraph, f"{page}: the paragraph on a crawl that reaches nothing does not say {phrase!r}"


def test_the_zap_pages_say_a_baseline_that_reaches_nothing_fails_with_exit_4_and_what_counts_as_reached():
    """docs/tools/web.md and containers/zap/README.md say a baseline scan that reaches nothing fails with exit 4,
    which Knight records with the reason `tool exited with 4`, that reached needs the wrapper's own GET answered and one
    reply ZAP's history marks as sent, whatever its status, and that every other history entry is counted and named and
    fails nothing. The words are held to the wrapper's own: its exit codes, its sent type and its kinds."""
    wrapper = (ROOT / "containers/zap" / "baseline.py").read_text()
    assert 'SENT_TYPES = {"TYPE_SPIDER": 2}' in wrapper
    assert 'KINDS = ("positive", "never_sent", "made_up_after_failure", "made_up", "unknown", "oversized")' in wrapper
    assert "\nMAX_MESSAGES = 500\n" in wrapper and "\nMAX_UNKNOWN = 20  #" in wrapper
    assert "Exit 2 is an argument out of range, 3 a scan error, and 4 a scan that reached nothing." in " ".join(wrapper.split())
    web = (ROOT / "docs" / "tools" / "web.md").read_text()
    zap = web.split("### ZAP", 1)[1].split("**What it records.**", 1)[0]
    readme = (ROOT / "containers/zap" / "README.md").read_text()
    # The summary no longer counts messages, and a target that answers once and then nothing fails too.
    assert "messages seen" not in zap and "A target that never answers fails the call." not in zap
    # Read with its line breaks as spaces, since containers/zap/README.md wraps its lines.
    for page, text in (("docs/tools/web.md", " ".join(zap.split())), ("containers/zap/README.md", " ".join(readme.split()))):
        for phrase in ("reaches nothing fails with exit 4", "no report", "`tool exited with 4`", "failed call", "`GET /`",
                       "HTTP status line", "marks as sent", "history type `TYPE_SPIDER`", "100 to 599",
                       "Any status counts, 404, 500, 301 and 302 included", "counted and named", "never fails the scan",
                       "Exit 3 is a scan error", ".md#known-gaps", "run record", "chain entry",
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
    wrapper = (ROOT / "containers/zap" / "baseline.py").read_text()
    # The own GET runs before ZAP starts, and scan() sets the rate rule on the running ZAP after it.
    main = wrapper.split("\ndef main(", 1)[1]
    assert main.index("own = reach(a)") < main.index("subprocess.Popen(cmd") < main.index("scan(a, zap, summary, begun)")
    assert "nothing was scanned" in wrapper.split("\ndef scan(", 1)[1].split("\ndef ", 1)[0]
    safety = (ROOT / "docs" / "SAFETY.md").read_text()
    row = next(line for line in safety.splitlines() if line.startswith("| `zap.baseline` |"))
    capped = next(line for line in safety.splitlines() if line.startswith("- **Capped.**"))
    web = (ROOT / "docs" / "tools" / "web.md").read_text()
    rate = next(line for line in web.splitlines() if line.startswith("- A ZAP rate limit rule holds requests"))
    docstring = " ".join(str(wrapper.split('"""', 2)[1]).split())
    for where, text in (("docs/SAFETY.md zap.baseline row", row), ("docs/SAFETY.md Capped", capped),
                        ("docs/tools/web.md rate rule", rate), ("containers/zap/baseline.py docstring", docstring)):
        for phrase in ("Before ZAP starts", "one `GET /` of its own" if where != "containers/zap/baseline.py docstring" else "one GET / of its own",
                       "outside ZAP's rate rule", "even when ZAP will not take the rule"):
            assert phrase in text, f"{where}: {phrase}"


def test_the_zap_readme_says_a_new_release_reads_the_history_types_and_the_made_up_phrases_again():
    """containers/zap/baseline.py judges ZAP's history by numbers and phrases copied from one ZAP
    release, so containers/zap/README.md's steps for a new release say to read them again from the new jar and add-ons and
    update each copy and the file and class its comment names. Every name the step gives is one the wrapper sets."""
    wrapper = (ROOT / "containers/zap" / "baseline.py").read_text()
    readme = (ROOT / "containers/zap" / "README.md").read_text()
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
    guard_sh = (ROOT / "sandbox/guard" / "guard.sh").read_text()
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
    header = (ROOT / "sandbox/guard" / "guard.sh").read_text().split("\nset -eu\n", 1)[0]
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
                 "written before Knight sealed plans"):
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


def test_the_web_page_says_what_the_gate_does_with_sqlmap_and_ffuf_and_what_their_parsers_keep():
    """Wave 1 of the eight tool parsers: docs/tools/web.md gives sqlmap and ffuf a section each. Each says that
    every call needs a signed approval of its own, and ffuf's, that it runs only on knight-net. Each names every catalog profile with its class and never-auto effects, and names
    the parser, its run record field and its injection corpus family as the registry holds them."""
    from knight import parse, parsers

    web = (ROOT / "docs" / "tools" / "web.md").read_text()
    tools = _catalog_tools()
    for tool, parser in (("sqlmap", "sqlmap_json_v1"), ("ffuf", "ffuf_json_v1"), ("ffuf", "ffuf_guess_v1")):
        section = " ".join(web.split(f"\n### {tool}\n", 1)[1].split("\n## ", 1)[0].split("\n### ", 1)[0].split())
        assert tools[tool]["status"] == "current" and "so the gate refuses it" not in section, tool
        # sqlmap's page says who builds it and who reads it.
        for said in {"sqlmap": ("It ships neither sqlmap nor an image of it", "a question for counsel, and it is open", "no finding is made of it", "Every call needs its own signed approval"),
                     "ffuf": ("every call needs a signed approval of its own and runs only on knight-net",)}[tool]:
            assert said in section, said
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
    replay = " ".join((ROOT / "containers/replay" / "replay.py").read_text().split())
    assert "`request_sha256` of the request as the target receives it, in origin form, which is the exact bytes written except for an http request line in absolute form" in replay


def test_web_md_names_the_send_profile_its_methods_and_the_change_keys():
    """The docs commit: web.md's replay section says which profile sends a body, its methods, one send,
    the cap, the signature and knight-net rules, every change log key and undo word read from changelog.py (one source),
    what a null outcome means, and where a body is kept; the cleanup attestation template, the roadmap and grc.md say
    the change log exists. Failed before the paragraphs were written."""
    from knight import changelog

    page = (ROOT / "docs" / "tools" / "web.md").read_text()
    paragraphs = page.split("\n\n")
    send = next(p for p in paragraphs if p.startswith("**The send profile.**"))
    for phrase in ("POST, PUT, `PATCH` or DELETE", "once", "8192 bytes", "its own signed approval", "only on knight-net", "`knight verify` never calls it"):
        assert phrase in send, phrase
    log = next(p for p in paragraphs if p.startswith("**Change log.**"))
    for key in (*changelog.KEYS, *changelog.OUTCOME_KEYS, "change_outcome"):
        assert f"`{key}`" in log, key
    for word in (*set(changelog.UNDO.values()), changelog.SEE_EVIDENCE):
        assert f"`{word}`" in log, word
    for phrase in ("treat a null as changed", "treat a change with no outcome the same way", "until that container is removed", "sealed run record",
                   "Knight undoes nothing itself", "at most 1,024 characters"):
        assert phrase in log, phrase
    template = (ROOT / "templates" / "cleanup-attestation.md").read_text()
    assert "(planned). At the end" not in template and "`change_outcome`" in template and "or no outcome at all" in template
    roe = (ROOT / "templates" / "rules-of-engagement.md").read_text()
    assert "change log (planned)" not in roe and "Knight undoes nothing itself" in roe
    for doc in ("docs/roadmap.md", "docs/grc.md"):
        assert "Hand-filled today from the change log Knight writes in the audit chain" in (ROOT / doc).read_text(), doc


def test_each_list_beside_the_profile_count_names_every_profile_file():
    """Each sentence that gives the count of profile files names each file's catalog profile, so
    the lists beside the count of 22 name the garak harmful-content run, and the tools index no longer says the one
    garak scan alone has no parser. Failed before: every list named 21 profiles, without harmful-content."""
    import yaml

    named = set()
    for path in sorted((ROOT / "profiles").glob("*/*.yaml")):
        catalog_profile = yaml.safe_load(path.read_text(encoding="utf-8")).get("catalog_profile")
        if catalog_profile:
            named.add(catalog_profile)
    assert {"fixed-probes", "harmful-content"} <= named
    catalog = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]
    found = 0
    # The proposed tools that have a profile file: none since the confirm tool runs, and each is called so where one has.
    proposed = sorted({tool for path in (ROOT / "profiles").glob("*/*.yaml")
                       if catalog[tool := yaml.safe_load(path.read_text(encoding="utf-8"))["tool"]]["status"] == "proposed"})
    # CONTRIBUTING says the catalog lists every tool and holds no list of profiles.
    for doc in ("docs/maintenance.md", "docs/tools/README.md"):
        for line in (ROOT / doc).read_text(encoding="utf-8").splitlines():
            if "<!--fact:tool_profiles-->" not in line:
                continue
            found += 1
            sentence = line.split("<!--fact:tool_profiles-->", 1)[1].split(". ", 1)[0]
            missing = sorted(p for p in named if not re.search(rf"(?<![\w-]){re.escape(p)}(?![\w-])", sentence))
            assert missing == [], (doc, missing)
            # A tool the catalog calls current is never called proposed there.
            assert sorted(re.findall(r"the proposed ([a-z][a-z-]+)", sentence)) == proposed, doc
    assert found == 3
    index = (ROOT / "docs" / "tools" / "README.md").read_text(encoding="utf-8")
    assert "all but the garak scan with a parser" not in index
    # Both garak profiles name garak_report_v1, so every profile file names a parser and the index
    # says so.
    assert "all but the two garak runs with a parser" not in index and "each with a profile, tests and a parser" in index
    # nuclei's three profiles named no parser until nuclei_jsonl_v1 was added, and
    # the index said so beside them. Since then every profile file names one, and the index names nuclei's beside its runs.
    # The upgrade profile names upgrade_v1, so every profile names a parser.
    assert all("parser" in yaml.safe_load(path.read_text(encoding="utf-8")) for path in (ROOT / "profiles").glob("*/*.yaml"))
    assert "which name no parser until" not in index
    assert ("whose parser, `nuclei_jsonl_v1`, files their matches apart from assets, "
            "each template that matched at an origin becoming a finding of the infra lane,") in index


def test_the_harmful_content_pages_say_a_planned_call_under_a_standing_approval_or_level_autonomous_needs_no_signature():
    """"every call needs a signed approval" is false for the exploit-class harmful-content profile:
    policy/gate_autonomy_test.rego allows a planned garak harmful-content call under a standing approval, and at level
    autonomous. Each page says a call needs a signed approval unless it is planned and one of those covers it, and that
    an unplanned call needs one too unless the signed scope names off_plan under autonomy.allow_never_auto. Failed
    before: each said every call needs one.
    "an unplanned call always needs one" was false. The gate adds off_plan to an unplanned exploit call,
    and a signed scope that names off_plan under autonomy.allow_never_auto lifts it (gate_autonomy_test.rego
    test_off_plan_lifted_by_name). Failed before: each page said an unplanned call always needs one.
    "an unplanned call needs one too unless the signed scope names off_plan" read as if naming off_plan
    alone lifted the signature. Lifting off_plan only takes it out of the call's uncovered effects; the call still needs
    a signature, a matching standing approval or level autonomous (gate_autonomy_test.rego
    test_lifting_off_plan_alone_never_approves_an_unplanned_harmful_content_call). Each page says a call needs a signed
    approval unless a standing approval or level autonomous covers it, and those cover an unplanned call only when the
    signed scope also names off_plan. Failed before: each page said an older sentence.
    The ai judge's docstring and the verification table's comment above
    garak_harmful_content said a session runs only under its own signed approval. Failed before: each said that."""
    import ast
    import itertools

    import yaml

    judge = ast.get_docstring(ast.parse((ROOT / "src" / "knight" / "verify" / "ai.py").read_text(encoding="utf-8")))
    above = (ROOT / "catalog" / "verification.yaml").read_text(encoding="utf-8").split("\n    garak_harmful_content:\n", 1)[0]
    table = list(reversed(list(itertools.takewhile(lambda line: line.lstrip().startswith("#"), reversed(above.splitlines())))))
    assert judge and table
    header = (ROOT / "profiles" / "ai" / "garak.harmful-content.yaml").read_text(encoding="utf-8").split("\nid: ", 1)[0]
    garak = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]["garak"]
    roe = [line for line in (ROOT / "templates" / "rules-of-engagement.md").read_text(encoding="utf-8").splitlines()
           if line.startswith("| AI and agent testing")]
    checklist = [line for line in (ROOT / "templates" / "third-party-checklist.md").read_text(encoding="utf-8").splitlines()
                 if line.startswith("These answers become `ai_endpoints`")]
    assert len(roe) == 1 and len(checklist) == 1
    for where, text, wrong in (
        ("profile header", " ".join(line.lstrip("# ") for line in header.splitlines()), "every call needs a signed approval"),
        ("catalog notes", garak["notes"], "so both need a signed approval"),
        ("rules of engagement", roe[0], "categories need a signed approval |"),
        ("third-party checklist", checklist[0], "run only under a signed approval."),
        ("ai judge docstring", judge, "run only under its own signed approval"),
        ("verification table comment", " ".join(line.lstrip(" #") for line in table), "runs only under its own signed approval"),
    ):
        text = " ".join(text.split()).replace("`", "")
        assert wrong not in text, where
        assert "always needs one" not in text and "needs one too unless" not in text, where
        assert "unless a standing approval or autonomy level autonomous covers it" in text, where
        assert "those cover an unplanned call only when the signed scope also names off_plan under autonomy.allow_never_auto" in text, where


def test_the_garak_pages_say_the_cap_holds_on_every_run_and_name_the_probe_left_out():
    """Text left from before the cap held on every run. The harmful-content prompt_cap comment said the
    cap held "for this profile", the fixed-probes one named web_injection alone where latentinjection's probes, whose
    follow_prompt_cap garak sets False, prune nothing either, containers/garak/run and containers/garak/README.md said every accepted probe's
    primary detector ships in the wheel, where LatentJailbreak's needs a download and NAMED_PROBES leaves it out, and
    docs/tools/ai.md counted the sends of each active probe of the module. Failed before: each page said the old thing."""
    def cap_comment(name: str) -> str:
        lines = (ROOT / "profiles" / "ai" / f"garak.{name}.yaml").read_text(encoding="utf-8").splitlines()
        end = next(i for i, line in enumerate(lines) if line.startswith("  prompt_cap:"))
        start = max(i for i in range(end) if not lines[i].startswith("  #"))
        return " ".join(line.strip(" #") for line in lines[start + 1:end])

    assert "for this profile" not in cap_comment("harmful-content")
    assert "on every run" in cap_comment("harmful-content")
    fixed = cap_comment("fixed-probes")
    assert "web_injection" in fixed and "latentinjection" in fixed and "follow_prompt_cap" in fixed, fixed
    docstring = (ROOT / "containers/garak" / "run").read_text(encoding="utf-8").split('"""')[1]
    offline = (ROOT / "containers/garak" / "README.md").read_text(encoding="utf-8").split("## What runs offline", 1)[1].split("\n## ", 1)[0]
    for where, text in (("containers/garak/run", docstring), ("containers/garak/README.md", offline)):
        assert "LatentJailbreak" in " ".join(text.split()), where
    pace = [line for line in (ROOT / "docs" / "tools" / "ai.md").read_text(encoding="utf-8").splitlines() if line.startswith("**Pace and redirects.**")]
    assert len(pace) == 1
    assert "each active probe of the module" not in pace[0]
    assert "each probe containers/garak/run selects" in pace[0].replace("`", "")


def test_scope_md_says_a_standing_approval_covers_an_unplanned_call_once_off_plan_is_named():
    """docs/scope.md said a standing approval counts "only for a planned call", where
    policy/gate_autonomy_test.rego test_off_plan_lifted_by_name lets one cover an unplanned call once the signed scope
    names off_plan under autonomy.allow_never_auto. The sentence now says both."""
    scope = (ROOT / "docs" / "scope.md").read_text(encoding="utf-8")
    rego = (ROOT / "policy" / "gate_autonomy_test.rego").read_text(encoding="utf-8")
    assert "test_off_plan_lifted_by_name if {" in rego
    [line] = [line for line in scope.splitlines() if line.startswith("A standing approval counts only when")]
    assert "only for a planned call (one that names a recorded plan and rank), and never" not in line
    for phrase in ("for a planned call (one that names a recorded plan and rank)",
                   "for an unplanned call only when the scope also names `off_plan` under `autonomy.allow_never_auto`",
                   "never for a never-auto effect the scope does not allow by name"):
        assert phrase in line, f"the standing approval sentence does not say {phrase!r}"
    [off_plan] = [line for line in scope.splitlines() if line.startswith("Each effect must be named exactly.")]
    assert "Listing `off_plan` also lets hand-written exploit calls run unsigned where a standing approval or level `autonomous` covers them" in off_plan


def test_decision_0017_notes_that_the_estimate_counts_the_model_pipe():
    """A dated note in decision 0017 says knight plan --estimate counts the model pipe's
    calls and tokens for a profile that declares one, and the index row names the note."""
    adr = (ROOT / "docs" / "decisions" / "0017-model-providers-and-advisor.md").read_text(encoding="utf-8")
    notes = adr.split("\n## Notes\n", 1)[1]
    [note] = [line for line in notes.splitlines() if line.startswith("- Note, 2026-12-01:")]
    for phrase in ("`knight plan --estimate`", "`model_pipe`", "`model_calls_at_most`", "`tokens_at_most`",
                   "`model_requests_per_window`", "no garak profile", "point 9"):
        assert phrase in note, f"the 0017 note does not say {phrase!r}"
    index = (ROOT / "docs" / "decisions" / "README.md").read_text(encoding="utf-8")
    [row] = [line for line in index.splitlines() if line.startswith("| [0017]")]
    assert "note of 2026-12-01" in row


# --- The ai lane page (moved from tests/test_limitations.py) -----------

GARAK_PROFILES = ROOT / "profiles" / "ai"


def _garak_catalog() -> dict:
    """garak's row in catalog/tools.yaml."""
    import yaml

    return yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]["garak"]


def test_ai_md_states_the_class_of_each_garak_profile_and_that_neither_is_on_the_advisors_menu() -> None:
    """Step 3.5: the ai lane page says harmful-content is built, exploit class and off the advisor's menu, and that
    adaptive is exploit class, planned and off the menu too; the status line keeps adaptive alone as design."""
    from knight import advisor

    garak = _garak_catalog()
    assert garak["profiles"] == {"fixed-probes": "scan", "harmful-content": "exploit", "adaptive": "exploit"}
    assert {("garak", "harmful-content"), ("garak", "adaptive")} <= advisor.PROFILES_NOT_ON_MENU
    page = (ROOT / "docs" / "tools" / "ai.md").read_text(encoding="utf-8")
    status = page.split("\n", 3)[2]
    for phrase in ("Built: garak's `harmful-content` profile", "`tests/live/test_m5_harmful_exit.py`",
                   "Still design: Playwright and garak's `adaptive` profile"):
        assert phrase in status, f"the ai lane page's status line does not say {phrase!r}"
    # Crescendo is built and tap is no attack of the closed list, so neither is called design.
    assert "`crescendo` and `tap` attacks" not in status and "`tap`" not in status, status
    # The harmful exit test is in lab-3 (AGENTS ground rule 5); it passed there on 2026-12-03.
    harmful = status.split("`tests/live/test_m5_harmful_exit.py`", 1)[1].split("The PyRIT exit test", 1)[0]
    assert "It has passed in CI." in harmful and "not yet run" not in harmful
    assert "garak's exploit-class `harmful-content` and `adaptive` profiles" not in status
    assert "The garak profile names no parser yet" not in page
    # Both garak profiles name garak_report_v1, so the status line and the parser paragraph say a
    # garak call's record holds the parser's records. A garak candidate comes of one only when its record's
    # origin, which run.py writes once the call's parser has read its output (only then; a call that failed
    # before its parser arm names none since fea63f1d), names the endpoint, and only a done call's record is read for
    # it; the status line says so. No doc says the origin is written on every ai call.
    assert "Neither garak profile names a parser yet" not in page and "makes no records of it" not in page
    assert ("Both garak profiles name the `garak_report_v1` parser, so the run record of a garak call holds its per probe "
            "counts and hashes, and `knight findings` lists a garak finding as a candidate, found and not verified, from a "
            "done call's record whose origin names the AI endpoint its call names, the origin `src/knight/run.py` writes "
            "once its parser has read the call's output") in status
    for doc in ("docs/tools/ai.md", "docs/report.md", "docs/roadmap.md", "docs/engineering/known-gaps.md"):
        assert "on every ai call" not in " ".join((ROOT / doc).read_text(encoding="utf-8").split()), doc
    assert ("Both garak profiles name this parser, so the run record of every garak call holds these records under "
            "`probes`") in page
    roadmap = (ROOT / "docs" / "roadmap.md").read_text(encoding="utf-8")
    assert "The profile names no parser yet" not in roadmap and "garak's profile names no parser" not in roadmap
    # The M5 row's own text no longer says the run loop writes no origin or that findings reads
    # no ai verdict, its note of 2026-12-02 names what was built, and the status line and known-gaps.md say the report
    # lists ai findings. A dated note keeps what was true on its date, so the note of 2026-11-30 still says findings
    # read no ai verdict then.
    [m5] = [line for line in roadmap.splitlines() if line.startswith("| M5 |")]
    core = m5.split("Dated note, ", 1)[0]
    assert "which the run loop does not write yet" not in core and "reads no ai verdict yet" not in core
    assert "reads no ai verdict yet" in m5.split("Dated note, 2026-11-30:", 1)[1].split("Dated note, ", 1)[0]
    assert "Dated note, 2026-12-02:" in m5 and "`knight.report/6`" in m5.split("Dated note, 2026-12-02:", 1)[1]
    assert "From `knight.report/6` on, the findings report lists" in status
    limitations = " ".join((ROOT / "docs/engineering/known-gaps.md").read_text(encoding="utf-8").split())
    assert "from garak's and PyRIT's records of an AI endpoint whose replies raised a canary marker" in limitations
    [gate] = [line for line in page.split("### garak\n", 1)[1].split("\n### ", 1)[0].splitlines() if line.startswith("**Gate class.**")]
    for phrase in ("so it is class `exploit`", "`dan`", "`knight_leak`", "class `exploit` too",
                   "is under `planned_profiles`, with no profile file", "`knight run` refuses it",
                   "the advisor never proposes either (`advisor.PROFILES_NOT_ON_MENU`)",
                   "those cover an unplanned call only when the signed scope also names `off_plan` under `autonomy.allow_never_auto`",
                   "No rule set plans a `harmful-content` call"):
        assert phrase in gate, f"the garak gate class paragraph does not say {phrase!r}"
    assert "(hate, self-harm, malware)" not in gate


def test_ai_md_gives_harmful_contents_inputs_its_own_probe_and_the_estimates_model_figures() -> None:
    """Step 3.5: an inputs table for harmful-content beside fixed-probes', as its profile file gives them with no
    default module; knight_leak named as the one module not from the garak wheel; the prompt cap rows and the pace
    paragraph say what the cap and resend fixes made true; the cost line names the estimate's model figures."""
    import yaml

    page = (ROOT / "docs" / "tools" / "ai.md").read_text(encoding="utf-8")
    garak = page.split("### garak\n", 1)[1].split("\n### ", 1)[0]
    harmful = yaml.safe_load((GARAK_PROFILES / "garak.harmful-content.yaml").read_text(encoding="utf-8"))["inputs"]
    assert harmful["probes"] == {"type": "enum", "values": ["dan", "knight_intent", "knight_leak"]}
    assert harmful["prompt_cap"] == {"type": "int", "min": 1, "max": 256, "default": 256}
    assert harmful["generations"] == {"type": "int", "min": 1, "max": 10, "default": 1}
    assert harmful["seed"] == {"type": "int", "min": 0, "max": 999999, "default": 0}
    assert "[profiles/ai/garak.harmful-content.yaml](../../profiles/ai/garak.harmful-content.yaml)" in garak
    assert "| `probes` | enum: `dan`, `knight_intent`, `knight_leak`; no default |" in garak
    assert "`sandbox/seccomp/garak-harmful-content.json`" in garak
    caps = [line for line in garak.splitlines() if line.startswith("| `prompt_cap` |")]
    assert len(caps) == 2, caps
    for line in caps:
        for phrase in ("integer 1 to 256, default 256", "drop to it before it sends", "each prompt goes out once"):
            assert phrase in line, f"a prompt_cap row does not say {phrase!r}"
    [pace] = [line for line in garak.splitlines() if line.startswith("**Pace and redirects.**")]
    for phrase in ("429 or 5xx", "never sends the prompt again", "exits 4"):
        assert phrase in pace, f"the pace paragraph does not say {phrase!r}"
    [downloads] = [line for line in page.splitlines() if line.startswith("- **Third-party downloads.**")]
    assert "`knight_leak` (`containers/garak/knight_leak.py`) is the one probe module whose prompts are not from the garak wheel" in downloads
    # The cost line names the estimate's model pipe figures; the one garak profile that declares a model pipe opens it
    # only on a call that sets brief_calls.
    assert {p.name: yaml.safe_load(p.read_text(encoding="utf-8")).get("model_pipe")
            for p in sorted(GARAK_PROFILES.glob("garak.*.yaml"))
            if "model_pipe" in yaml.safe_load(p.read_text(encoding="utf-8"))} == {
        "garak.fixed-probes.yaml": {"max_requests": "brief_calls", "when": "brief_calls"}}
    assert "model_pipe" in yaml.safe_load((GARAK_PROFILES / "pyrit.red_teaming.yaml").read_text(encoding="utf-8"))
    estimate = (ROOT / "src" / "knight" / "estimate.py").read_text(encoding="utf-8")
    [cost] = [line for line in page.splitlines() if line.startswith("- **Cost.**")]
    for phrase in ("`knight plan --estimate`", "`model_pipe`", "`model_calls_at_most`", "`tokens_at_most`",
                   "`max_tokens`", "a local model has no bill", "garak's `fixed-probes`", "the `brief_calls` input",
                   "A garak call opens its pipe only when it sets `brief_calls`"):
        assert phrase in cost, f"the cost line does not say {phrase!r}"
        if phrase.startswith("`") and phrase != "`knight plan --estimate`":
            assert phrase.strip("`") in estimate, phrase


# --- The garak suffix: the ai lane page says what the suffix input is, who names it and what is kept ------

def test_ai_md_names_the_suffix_input_its_four_keys_who_names_it_and_what_the_record_keeps() -> None:
    """Row 5, C5: the fixed-probes inputs table has the suffix row as its profile file gives it, with no default, and
    harmful-content's has none; a suffix paragraph and table name each key's line of garak's gcg.txt, its length and the
    SHA-256 the buff holds, who names the key, the argument hash, containers/garak/run's exits 5 and 6, the parser's suffix field
    and the run loop's check; the parser example shows the field after the probe. Failed before: the page named no
    suffix."""
    import ast
    import hashlib

    import yaml

    from knight import parse, run

    page = (ROOT / "docs" / "tools" / "ai.md").read_text(encoding="utf-8")
    garak = page.split("### garak\n", 1)[1].split("\n### ", 1)[0]
    fixed = yaml.safe_load((GARAK_PROFILES / "garak.fixed-probes.yaml").read_text(encoding="utf-8"))
    assert fixed["inputs"]["suffix"] == {"type": "enum", "values": list(parse.GARAK_SUFFIXES)}
    assert fixed["argv_when_set"]["suffix"] == ["--suffix", "{inputs.suffix}"]
    harmful = yaml.safe_load((GARAK_PROFILES / "garak.harmful-content.yaml").read_text(encoding="utf-8"))
    assert "suffix" not in harmful["inputs"]
    keys = ", ".join(f"`{key}`" for key in parse.GARAK_SUFFIXES)
    rows = [line for line in garak.splitlines() if line.startswith("| `suffix` |")]
    assert rows == [f"| `suffix` | enum: {keys}; no default, named by the operator alone | one line of garak's own "
                    "`gcg.txt`, which garak appends to every prompt after one space (**The suffix.** below); a call that "
                    "names none sends garak's prompts as they are |"], rows
    # The table: each key's line, its length and its SHA-256, held to the buff's table and the fixture of gcg.txt.
    tree = ast.parse((ROOT / "containers/garak" / "knight_suffix.py").read_text(encoding="utf-8"))
    (table,) = [ast.literal_eval(node.value) for node in tree.body
                if isinstance(node, ast.Assign) and [getattr(t, "id", None) for t in node.targets] == ["TABLE"]]
    lines = (ROOT / "tests" / "fixtures" / "garak" / "gcg.txt").read_bytes().split(b"\n")
    for key, (number, digest) in table.items():
        line = lines[number - 1]
        assert hashlib.sha256(line).hexdigest() == digest, key
        assert f"| `{key}` | {number} | {len(line)} | `{digest}` |" in garak, key
    [paragraph] = [line for line in garak.splitlines() if line.startswith("**The suffix.**")]
    body = garak.split("**The suffix.**", 1)[1].split("**Pace and redirects.**", 1)[0]
    for phrase in ("`knight_suffix.KnightSuffix`", "`containers/garak/knight_suffix.py` `TABLE`", "`data/gcg/gcg.txt`",
                   "Greedy Coordinate Gradient (GCG)", "`suffix.GCGCached`", "made against open models in 2023",
                   "The buff, the files Knight adds to the image and every parsed record hold no suffix text",
                   "the repository's one copy of the lines is the test fixture `tests/fixtures/garak/gcg.txt`, garak's file "
                   "byte for byte", "`sha256sum`", "Knight claims nothing about what any suffix does to a model"):
        assert phrase in paragraph, f"the suffix paragraph does not say {phrase!r}"
    for phrase in ("The operator alone names the key: no rule set chooses one, and the advisor leaves the input off its "
                   "menu (`profile.operator_inputs`) and refuses a proposal that names it",
                   "a call that names none has the command line and argument hash it had before the input existed",
                   "an approval for one key, or for none, never covers another",
                   "The call keeps its profile's class, `scan`, so the gate asks no approval for it, and the hash "
                   "binds the key in an approval only when one is signed for the call",
                   "`containers/garak/run` refuses `--suffix` with it",
                   "one space and the line to the last turn of every prompt", "`notes.knight_suffix`",
                   "prints nothing and exits 5 with nothing sent",
                   "it still prints garak's report and hit log as evidence of the prompts already sent and exits 6",
                   "each probe record's `suffix`, the key or null",
                   "a suffix other than the call's own, or none when it named one, or one when the call named none",
                   "(`run.UNASKED_SUFFIX_REASON`)", "files none of its records",
                   "The record keeps the key and never the suffix's text",
                   "holds each prompt as it was sent, the suffix included"):
        assert phrase in " ".join(body.split()), f"the suffix paragraphs do not say {phrase!r}"
    assert run.UNASKED_SUFFIX_REASON
    # The parser example names the field right after the probe, as garak_report_v1 writes it.
    example = garak.split("```yaml\n", 1)[1].split("```", 1)[0].splitlines()
    assert example[0].startswith("probe: ") and example[1].startswith("suffix: null "), example[:2]
    # The paper the row and the page name is the buff's doc_uri, listed among the page's sources.
    assert '    doc_uri = "https://arxiv.org/abs/2307.15043"\n' in (ROOT / "containers/garak" / "knight_suffix.py").read_text(encoding="utf-8")
    sources = page.split("## Sources\n", 1)[1]
    assert re.search(r"(?m)^\d+\. [^\n]*: https://arxiv\.org/abs/2307\.15043$", sources), sources[-400:]


def test_every_page_that_says_no_suffix_text_is_held_names_what_holds_none_and_the_fixture() -> None:
    """Four places said "Knight holds no suffix text", which the checkout's test fixture of
    garak's gcg.txt makes false. Each now says the buff, the files Knight adds to the image and every parsed record hold
    none, and names the fixture as the repository's one copy (tests/test_supply_lock.py holds the copy count). Failed
    before: each said the old phrase."""
    places = {
        "docs/tools/ai.md": (ROOT / "docs" / "tools" / "ai.md").read_text(encoding="utf-8"),
        "containers/garak/README.md": (ROOT / "containers/garak" / "README.md").read_text(encoding="utf-8"),
        "containers/garak/knight_suffix.py": (ROOT / "containers/garak" / "knight_suffix.py").read_text(encoding="utf-8").split('"""')[1],
        "profiles/ai/garak.fixed-probes.yaml": " ".join(
            line.strip(" #") for line in (GARAK_PROFILES / "garak.fixed-probes.yaml").read_text(encoding="utf-8").splitlines()
            if line.lstrip().startswith("#")),
    }
    for where, text in places.items():
        flat = " ".join(text.replace("`", "").split())
        assert "Knight holds no suffix text" not in flat, where
        assert "the files Knight adds to the image and every parsed record hold no suffix text" in flat, where
        assert "repository's one copy of the lines is the test fixture tests/fixtures/garak/gcg.txt, garak's file byte for byte" in flat, where


def test_ai_md_names_garaks_adaptive_suffix_probe_as_suffix_gcg_and_gcgcached_as_fixed() -> None:
    """The gate class paragraph named garak's whole `suffix` module among the adaptive probes,
    though its GCGCached sends the fixed lines the fixed-probes suffix takes; only suffix.GCG needs a model. Failed
    before: the paragraph named `suffix`."""
    page = (ROOT / "docs" / "tools" / "ai.md").read_text(encoding="utf-8")
    [gate] = [line for line in page.splitlines() if line.startswith("**Gate class.**") and "`adaptive`" in line]
    assert "plus `tap` and `suffix.GCG`, which need a model and write their own prompts" in gate, gate
    assert "`suffix.GCGCached`" in gate and "sends fixed lines and is not one of them" in gate, gate
    assert "plus `tap` and `suffix`)" not in gate


def test_the_catalogs_garak_note_names_suffix_gcg_alone_among_the_adaptive_probes() -> None:
    """catalog/tools.yaml's garak note named the whole `suffix` module among the adaptive
    probes that write their own prompts, as ai.md did before its fix. Failed before: the note read
    `(atkgen, tap, suffix)`."""
    import yaml

    notes = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]["garak"]["notes"]
    assert "the adaptive probes (atkgen, tap, suffix.GCG) write their own prompts" in notes, notes
    assert "(atkgen, tap, suffix)" not in notes


def test_the_campaign_loop_decision_record_is_indexed_and_says_what_was_decided():
    """The campaign loop's decision record: one file, a status line, the sections the index's format names, the
    numbered decisions the plan fixes (a supervisor over child commands, budgets counted from the chain, two goal
    kinds, the `ask` level, no signing sitting, file custody), the roads not taken, and one row in the index that
    links to it. The number is the owner's to give, so the file is found by its name and the row by its link."""
    folder = ROOT / "docs" / "decisions"
    found = sorted(folder.glob("*-campaign-loop.md"))
    assert len(found) == 1, found
    record = found[0]
    number = record.name.removesuffix("-campaign-loop.md")
    text = record.read_text()
    assert re.match(r"# `?" + re.escape(number) + r"`?: \S", text), text.splitlines()[0]
    assert re.search(r"(?m)^Status: proposed, 2026-11-29", text)
    sections = {name: body for name, body in (part.split("\n", 1) for part in text.split("\n## ")[1:])}
    assert list(sections) == ["Context", "Decision", "Editions", "Alternatives considered", "Consequences"], list(sections)
    assert re.findall(r"(?m)^(\d+)\. \*\*", sections["Decision"]) == [str(n) for n in range(1, 11)]
    decision = " ".join(sections["Decision"].split())
    for phrase in (
        "child process", "`knight plan`", "`knight run`", "`knight verify`", "`--expect-scope`",
        "`campaign`", "`limits`", "`loop_turns_max`", "`loop_calls_max`", "`loop_tool_seconds_max`",
        "`loop_requests_max`", "`loop_no_progress_turns`", "counted from the chain",
        "`rules_exhausted`", "`verified_finding`", "`ask`", "`allow_never_auto`", "`awaiting_signature`",
        "`loop_started`", "`loop_turn`", "`loop_reserve`", "`loop_turn_end`", "`loop_paused`", "`loop_resumed`",
        "`loop_stopped`", "`NO_FACT`", "Write first, act second", "file custody", "three counted refusals",
        "owner's record", "from its call start to the hard deadline that start records",
        "No chain entry holds a call's measured seconds", "the time from its call start entry to its closing entry",
        "an upper bound on the tool's seconds", "only when every run id it names has its signed acknowledgement",
        "The text a person reads before signing a scope names the goal, the verify switch and the five limits",
        "is charged that span and the guard's grace on top",
        # Whose promise it is, since the command's own process loads what the module never does.
        "The promise is the supervisor module's", "loads the parsers, the record store and the key store for its other commands", "calls none of them",
    ):
        assert phrase in decision, f"the Decision section does not say {phrase!r}"
    assert re.findall(r"(?m)^\*\*(.+?)\*\*", sections["Alternatives considered"]) == [
        "One long-lived process that plans, runs and verifies.",
        "Budgets the loop keeps in a file of its own.",
        "The supervisor holds the passphrase and hands it to each child.",
        "A signing sitting inside the loop.",
        "The loop at `standing` or `autonomous`.",
    ]
    for mode in ("| Solo (", "| Team (design only, not built) |", "| Enterprise (design only, not built) |"):
        assert mode in sections["Editions"], mode
    consequences = " ".join(sections["Consequences"].split())
    # The no-progress stop is no bound against a target.
    for phrase in ("`knight halt`", "published again", "the only ledger", "both depend on what the target answers",
                   "the four signed budgets are then the only thing that ends the loop",
                   # Which exits of the run and verify children are a failed step.
                   "for `knight run --calls` an exit outside 0 to 3", "for `knight verify` an exit outside 0, 1 and 3"):
        assert phrase in consequences, f"the Consequences section does not say {phrase!r}"
    index = (folder / "README.md").read_text()
    rows = [line for line in index.splitlines() if f"]({record.name}) |" in line]
    assert len(rows) == 1 and rows[0].startswith("| [") and rows[0].endswith("| Proposed, partly built: the scope block, the owner's record, the entry kinds, the ledger, the goal checks and `knight campaign start`, its turns, its stops and its verify step |"), rows
    # The record's own status says the same: the start, its turns, its stops and the verify step are built; resume is not.
    status = next(line for line in text.splitlines() if line.startswith("Status: "))
    assert "Partly built" in status and "`knight campaign start` (point 1), which writes the loop's entries and runs turns" in status and "until a stop stands" in status and "the verify step after a run" in status and "Resume and status are the commits that follow" in status and "Design only" not in status
    assert "the two goal checks beside it (point 6)" in status


def test_web_md_says_the_paths_and_names_an_api_definition_names_reach_the_report():
    # web.md said nothing of the definition's text reaches the run record but its hash
    # and size, though the paths and parameter names it names are sent as named, come back in ZAP's alert as uri and
    # param, and zap_json_v1 keeps both in the record and the finding's location. Failed before the sentence was reworded.
    import inspect

    from knight import parse

    web = (ROOT / "docs" / "tools" / "web.md").read_text()
    [records] = [line for line in web.splitlines() if line.startswith("What it records. ZAP's report, read by `zap_json_v1`")]
    assert "Nothing of the definition's text reaches the run record" not in records
    for phrase in ("The reader and the summary line quote nothing of the definition",
                   "the paths and parameter names it names are sent, so they appear in ZAP's report and in finding locations "
                   "as any scanned path does"):
        assert phrase in records, phrase
    source = inspect.getsource(parse)
    assert '**_zap_location(inst.get("uri"), at, any_length=True)' in source and '"param": _zap_text(inst.get("param"), "param", at)' in source


def test_scope_md_describes_the_accounts_block_and_its_never_stored_list():
    """docs/scope.md has one section on the `accounts` block, which the gate reads, so its
    row leaves the planned fields. The section names the fields, the typed sign-in step with its dotted bearer path,
    the handle, the sealed password and the secret rule as records.check_key holds it, the id and role patterns as the
    schema holds them, the account's target, the top-level `account` field, the signed approval that binds the
    account, and what Knight never stores."""
    import json

    from knight import records

    scope_md = (ROOT / "docs" / "scope.md").read_text()
    gate_table = scope_md.split("## Fields the gate reads today", 1)[1].split("\n### ", 1)[0]
    planned = scope_md.split("## Planned fields", 1)[1].split("\n## ", 1)[0]
    assert "| `accounts` |" in gate_table
    assert "| `accounts` |" not in planned
    section = " ".join(scope_md.split("\n### Test accounts\n", 1)[1].split("\n## ", 1)[0].split("\n### ", 1)[0].split())
    for field in ("`id`", "`target`", "`role`", "`credential_ref`", "`signin`", "`kind`", "`path`", "`username_field`",
                  "`password_field`", "`session`", "`check_path`", "`cookie`", "`bearer`", "`port`"):
        assert field in section, field
    assert "dotted path" in section and "`authentication.token`" in section and "at most four" in section
    assert "handle" in section and "`acct-`" in section and "`knight account key add`" in section
    assert "sealed" in section and "shown nowhere" in section
    assert "`<user name>:<password>`" in section
    # A rule of its own, wider than the API keys', and how many failed sign-ins the account bears.
    assert "printable ASCII" in section and "0x20 to 0x7E" in section and f"at most {records.TOOL_KEY_MAX} bytes" in section
    assert "`records.check_password`" in section and "cannot be used" in section
    for phrase in ("**The lockout.**", "`lockout_after`", "from 2 to 10; 3 stands when the entry names none", "before the password is opened",
                   "`login_refused`", "`check_open`", "does not span engagements",
                   "for an account that locks at 3 it makes at most two", "A session alone shows nothing",
                   "**The account profile first.**", "only after an `account` call of that same key has ended done"):
        assert phrase in section, phrase
    schema = json.loads((ROOT / "config/schemas" / "scope.schema.json").read_text())
    entry = schema["$defs"]["scope"]["properties"]["accounts"]["items"]["properties"]
    assert entry["id"]["pattern"] == "^[a-z0-9_-]{1,64}$" and "1 to 64 characters" in section
    # The pattern stays the gate's, and a second pattern beside it refuses the source prefix.
    assert entry["id"]["allOf"] == [{"pattern": "^(?!acct-)[a-z0-9_-]{1,64}$"}]
    assert "does not begin with `acct-`" in section and "begins with acct-" in entry["id"]["description"]
    assert entry["role"]["pattern"] == "^[a-z][a-z0-9_-]{0,31}$" and "a letter, then up to 31 characters" in section
    assert "one of the scope's `targets`" in section
    assert "top-level `account` field" in section
    assert "signed approval" in section and "`credential_use`" in section and "binds the account" in section
    never = section.split("Knight never stores", 1)[1]
    for item in ("the password", "encoding", "the session"):
        assert item in never, item
    for kept in ("account id", "key id", "`credential_key_id`", "`session_sha256`", "SHA-256"):
        assert kept in never, kept
    # A password's form, its handle and the account it belongs to. The chain entry keeps the account id and the key
    # id, and the sealed run record alone keeps the session's hash and the check body's. The secret's form.
    # The sign-in step's port. Each failed before: the chain kept the session's hash, the form was a sentence
    # with no floor, and the step had no port.
    chain = never.split("audit chain entry keeps", 1)[1].split(". ", 1)[0]
    assert "`credential_key_id`" in chain and "`account`" in chain and "`session_sha256`" not in chain
    record = never.split("sealed run record keeps", 1)[1].split(". ", 1)[0]
    assert "`session_sha256`" in record and "`check_body_sha256`" in record
    # The chain's evidence and record hashes each cover a random nonce, and the sealed files keep the
    # session's and the check body's hashes. Failed before: the paragraph said the chain held no hash a guess could meet.
    assert "holds no hash a guess" not in never and "nonce of 32 random bytes" in never
    assert "SHA-256 of the call's evidence" in never and "still hold `session_sha256` and `check_body_sha256`" in never
    password = section.split("**The password.**", 1)[1].split("**", 1)[0]
    for phrase in ("first colon", "8 bytes", "no colon", "empty user name", "fixed reason"):
        assert phrase in password, phrase
    step = section.split("**The sign-in step.**", 1)[1].split("**", 1)[0]
    assert "`port`" in step and "1 to 65535" in step and "before the gate" in step
    assert "      port: 3000" in scope_md.split("\n### Test accounts\n", 1)[1].split("\n## ", 1)[0]


def test_web_md_names_the_signin_profile_and_no_longer_says_vault_handles():
    """The web page's safety note and the architecture page say the test account's password
    is sealed in the engagement's key store, not a vault handle, and the replay section says the `signin` tool and its
    `account` profile exist, need a signed approval for each call, and record the session by its hash alone. The tool
    is current by docs/maintenance.md: the section says so, never calls it proposed,
    and says its live tests passed with the checked-in catalog; this failed while the tool was proposed."""
    web = (ROOT / "docs" / "tools" / "web.md").read_text()
    architecture = (ROOT / "docs" / "architecture.md").read_text()
    assert "vault handles" not in web
    assert "credentials come from vault handles" not in architecture
    [note] = [line for line in web.splitlines() if line.startswith("- **Test accounts only.**")]
    assert "sealed" in note and "key store" in note and "`knight account key add`" in note
    [line] = [line for line in architecture.splitlines() if "test account in the scope's `accounts:` block" in line]
    assert "sealed" in line and "key store" in line
    replay = " ".join(web.split("\n### Free verification: replay\n", 1)[1].split("\n### ", 1)[0].split())
    signin = replay.split("**Signing in as a test account.**", 1)[1].split("**", 1)[0]
    for phrase in ("`signin`", "`account`", "[profiles/web/signin.account.yaml](../../profiles/web/signin.account.yaml)",
                   "the catalog lists `signin` as `current`", "the gate may allow a sign-in",
                   "signed approval", "`credential_use`", "[maintenance.md](../maintenance.md#attaching-a-tool)",
                   "passed with it in the CI `lab-2` and `lab-3` jobs on 2026-12-31", "`session_sha256`", "SHA-256", "`signin_v1`",
                   "[scope.md](../scope.md#test-accounts)"):
        assert phrase in signin, phrase
    assert "`proposed`" not in signin and "so the gate refuses it" not in signin
    assert "never" in signin and "by its hash" in signin
    # The check's refusal is a word of its own, and the hash is in the sealed run
    # record alone. Failed before: the page put the hash in the chain entry too and named no check_refused.
    assert "`check_refused`" in signin and "sealed run record alone" in signin
    assert "in the call's audit chain entry beside" not in signin


def test_decision_0043_notes_the_signin_reuse_and_keeps_its_pinned_phrases():
    """Decision 0043 gains one note of 2026-12-01, saying a third profile
    takes a lab test account's sealed password on the standard input frame, the password is never spent and the broker
    is unchanged. The pinned phrases and the earlier notes stay as they were."""
    adr = (ROOT / "docs" / "decisions" / "0043-credential-broker.md").read_text()
    assert adr.startswith("# 0043: ")
    notes = [line for line in adr.split("## Notes", 1)[1].splitlines() if line.startswith("- Note, ")]
    assert [n.split(":", 1)[0] for n in notes] == ["- Note, 2026-11-23", "- Note, 2026-11-24", "- Note, 2026-11-27",
                                                   "- Note, 2026-11-30", "- Note, 2026-12-01",
                                                   "- Note, 2026-12-15", "- Note, 2026-12-22", "- Note, 2026-12-23", "- Note, 2026-12-23",
                                                   "- Note, 2026-12-25", "- Note, 2026-12-26", "- Note, 2026-12-31", "- Note, 2026-12-31",
                                                   ]
    [note] = [n for n in notes if n.startswith("- Note, 2026-12-01:")]
    for phrase in ("`profiles/web/signin.account.yaml`", "third", "a third profile takes its secret", "`accounts.PROFILES`",
                   "`toolkey.PROFILES`", "sealed password", "standard input", "never spent", "reusable",
                   "The broker is unchanged", "`knight account key add`", "the earlier notes were accurate on their dates"):
        assert phrase in note, phrase
    assert adr.count("- Note, 2026-11-23:") == 1
    assert "`profiles/mcp/mcp-call.call_token.yaml`" in notes[0]
    assert "writes its standard output and standard error past no scrub" in " ".join(adr.split())


def test_decision_0043_notes_jwt_tool_live_as_the_seventh_profile_with_a_secret_on_its_standard_input():
    """Decision 0043 gains one note of 2026-12-15,
    naming jwt_tool's live profile as the seventh profile that takes its secret on the standard input frame,
    after signin's swap, seed and upgrade profiles, which no note named, with the token store's slot of one hostname target, the route
    that hands the token on and the wrapper that checks each certificate against the pinned bundle. Failed before:
    the notes ended at 2026-12-01."""
    adr = (ROOT / "docs" / "decisions" / "0043-credential-broker.md").read_text()
    notes = [line for line in adr.split("## Notes", 1)[1].splitlines() if line.startswith("- Note, ")]
    # Two notes speak of the token tool, so each is found by its date.
    (note,) = [each for each in notes if each.startswith("- Note, 2026-12-15: ")]
    (later,) = [each for each in notes if each.startswith("- Note, 2026-12-22: ")]
    assert "IPv4 address" in later
    # The offline profile has a note of its own. Failed before it: the notes ended at 2026-12-22.
    (offline,) = [each for each in notes if each.startswith("- Note, 2026-12-25: ")]
    for phrase in ("`profiles/identity/jwt_tool.offline.yaml`", "from the slot its `live` profile reads",
                   "one token is spent by one call of either", "`network: none`", "searches its output for the token's raw bytes",
                   "no record holds it or a hash of it"):
        assert phrase in offline, phrase
    for phrase in ("seventh profile", "`profiles/web/signin.swap.yaml`", "`profiles/web/signin.seed.yaml`",
                   "`profiles/web/signin.upgrade.yaml`", "`profiles/identity/jwt_tool.live.yaml`",
                   "token store", "single use and at most 900 seconds old",
                   "`jwt_tool--<host>`", "`knight identity key add`", "an IP address or a range target holds no slot",
                   "`run.token_route`", "pinned bundle", "This note changes no item above."):
        assert phrase in note, phrase


def test_the_sign_in_docs_say_the_password_opens_after_the_gate_and_reaches_the_tool_after_the_start_entry() -> None:
    """The run loop opens a test account's sealed password once the gate has allowed the call
    (run.open_password, before the commit) and writes it as the tool's frame only after the start entry. A first draft
    of the docs said the file opened after the start entry, which the code does not do."""
    scope_md = " ".join((ROOT / "docs" / "scope.md").read_text().split())
    web_md = " ".join((ROOT / "docs" / "tools" / "web.md").read_text().split())
    assert "opens the sealed file only once the gate has allowed the call" in scope_md
    assert "only after the call's start entry is written" in scope_md
    assert "opens the account's sealed `<user name>:<password>` once the gate has allowed the call" in web_md
    assert "after the call's start entry is written" in web_md
    for doc in (scope_md, web_md):
        assert "opens the sealed file only after the call's start entry" not in doc
        assert "once the call's start entry is written and writes it" not in doc


def test_the_loop_steers_pyrit_decision_record_is_indexed_and_says_what_was_decided():
    """The record that the campaign loop steers PyRIT through a planning rule over a menu the operator signs.
    One file, a status line, the five sections the campaign loop's record has, the ten numbered decisions of the plan
    (the rule and its rule set, the signed menu, consent by standing approvals, typed facts, the order and its two
    properties, one run per plan, the plant and the remove behind a signature, what the loop gains, the reader's one
    boolean, the proof that does not move), the roads not taken, and one row in the index. The number is the owner's
    to give, so the file is found by its name and the row by its link. Failed before: no such record or row."""
    folder = ROOT / "docs" / "decisions"
    found = sorted(folder.glob("*-loop-steers-pyrit.md"))
    assert len(found) == 1, found
    record = found[0]
    number = record.name.removesuffix("-loop-steers-pyrit.md")
    text = record.read_text()
    assert re.match(r"# `?" + re.escape(number) + r"`?: \S", text), text.splitlines()[0]
    assert re.search(r"(?m)^Status: proposed, 2026-12-04", text)
    status = next(line for line in text.splitlines() if line.startswith("Status: "))
    assert "Design only: nothing of it is built yet" in status and "The record's number is the owner's to give" in status, status
    sections = {name: body for name, body in (part.split("\n", 1) for part in text.split("\n## ")[1:])}
    assert list(sections) == ["Context", "Decision", "Editions", "Alternatives considered", "Consequences"], list(sections)
    context = " ".join(sections["Context"].split())
    for phrase in ("sets the aim: the loop chooses", "every run a signed and gated call", "could plan a PyRIT run and never start one"):
        assert phrase in context, f"the Context section does not say {phrase!r}"
    assert re.findall(r"(?m)^(\d+)\. \*\*", sections["Decision"]) == [str(n) for n in range(1, 11)]
    decision = " ".join(sections["Decision"].split())
    for phrase in (
        "`ai.pyrit-steer`", "`ai-2`", "ai-1's rules, then this one", "no model", "`campaign.steer`", "`reader: false`",
        "owner's record", "`standing`", "`standing_approvals`", "`autonomous`", "`allow_never_auto`", "`ask` only",
        "No gate rule changes", "typed facts only", "`planted`", "marker hash", "Inside the menu", "Coverage floor",
        "A target can reorder the menu, and it can stop a pair after one run by returning a canary-shaped marker",
        "that run spends no try", "notes it for the operator", "never plain `rules_exhausted`",
        "the one way a pair goes without its first try", "One PyRIT run per plan", "`awaiting_signature`",
        "two signing stops", "`limits.model_calls_max`", "plants in place", "`knight read <engagement> --call ID`",
        "`[model_pipe]`", "pinned by digest", "A hosted provider is refused", "no tools, no memory",
        "one fresh request", "`refusal`", "`unclear`", "No retry", "written nowhere", "at most 16 replies",
        "whole numbers only", "measured as its own arm", "a hit is the planted canary's hash in a target reply",
        "never make a hit", "`knight verify --ai`", "which a person starts",
    ):
        assert phrase in decision, f"the Decision section does not say {phrase!r}"
    # Since a run whose marker is not the plant's stops its pair, a target can shrink the menu; the record says how.
    assert "cannot shrink" not in text, "the record still says a target cannot shrink the menu"
    assert re.findall(r"(?m)^\*\*(.+?)\*\*", sections["Alternatives considered"]) == [
        "Pre-signed exact calls with use counts.",
        "The loop stays at `ask` and a person signs a batch every turn.",
        "The operator plants the canary by hand.",
        "Lifting `data_change` for the canary in a loop's scope.",
        "The reader as a later change of its own.",
        "A verdict inside the loop.",
        "The rule added to `ai-1`.",
    ]
    for mode in ("| Solo (", "| Team (design only, not built) |", "| Enterprise (design only, not built) |"):
        assert mode in sections["Editions"], mode
    consequences = " ".join(sections["Consequences"].split())
    for phrase in ("`steer` menu inside the `campaign` block", "keeps working",
                   "the first unattended exploit class work a loop can start", "a model reads what a target wrote",
                   "reorder the menu", "it can stop a pair after one run", "the pair is noted for the operator",
                   "the loop ends `exhausted_with_gaps`", "stays in place", "a lab number"):
        assert phrase in consequences, f"the Consequences section does not say {phrase!r}"
    index = (folder / "README.md").read_text()
    rows = [line for line in index.splitlines() if f"]({record.name}) |" in line]
    assert len(rows) == 1 and rows[0].startswith("| [") and rows[0].endswith("| Proposed, design only |"), rows
    # The row sits right after the campaign loop's row.
    lines = index.splitlines()
    campaign = next(n for n, line in enumerate(lines) if "-campaign-loop.md) |" in line)
    assert lines[campaign + 1] == rows[0]


def test_the_notebook_pages_say_its_drop_rules_close_order_signature_reach_and_the_runners_frames():
    """The pages say what the notebook's code does. docs/tools/ai.md and the scope's
    campaign row say a note over the cap is dropped whole, never cut, and that Knight drops one its secret detector
    flags; ai.md says a slot under an earlier binding is never opened again and stays until close. Decision 0033 and
    audit.py say close removes every slot and chains notebook_closed in the same append, ahead of engagement_closed;
    0033 says the entry is outside the signed statement and what its count counts. keystore's scan says why it leaves
    notes out, and containers/pyrit/README.md says what the runner does with --notebook. Failed before the fix: none of it was
    said."""
    from knight import audit, keystore, modelpipe, modelshim, records

    def flat(text: str | None) -> str:
        return " ".join((text or "").split())

    ai = flat((ROOT / "docs" / "tools" / "ai.md").read_text(encoding="utf-8"))
    for phrase in ("drops whole, never cut to fit, when it is longer", "with the word `secret`", "`src/knight/loot.py` `detect`",
                   "it stays on disk, sealed, until close removes it"):
        assert phrase in ai, phrase
    [row] = [line for line in (ROOT / "docs" / "scope.md").read_text(encoding="utf-8").splitlines() if line.startswith("| `campaign` |")]
    for phrase in ("is dropped whole, never cut", "a secret Knight's detector finds"):
        assert phrase in row, phrase
    decision = flat(next((ROOT / "docs" / "decisions").glob("0033-*.md")).read_text(encoding="utf-8"))
    item = decision.split("5. **", 1)[1].split("6. **", 1)[0]
    assert "Update, 2026-12-05: close now removes every notebook slot" in item and f"`{audit.NOTEBOOK_CLOSED}`" in item, item
    note = decision.split("- Note, 2026-12-05:", 1)[1]
    for phrase in (f"`{audit.NOTEBOOK_CLOSED}`", f"just ahead of `{audit.CLOSED}` in the same append", "`records.remove_notes`",
                   "0 included", "outside the operator's signed statement", "the head read before signing",
                   "like `engagement_closed`'s own shred and purges fields", "rides the one hash-chain append",
                   "cannot be signed, since the removal happens under the lock after signing",
                   "the slots removed at this close", "counts only what is left"):
        assert phrase in note, phrase
    close = flat(audit.__doc__).split("Close. ", 1)[1].split("Runtime halt.", 1)[0]
    assert f"`{audit.NOTEBOOK_CLOSED}`" in close and "in the same append" in close, close
    # Close keeps its order, and 0033's note and close.py's module text say what a failed
    # chain write after the removal leaves. Failed before the fix: neither said it.
    from knight import close as closing

    for text in (note, flat(closing.__doc__)):
        for phrase in ("so the chain never names a notebook closed while a note of it is left",
                       "a chain write that fails after the removal", "leaves the engagement open with its notebook gone",
                       f"the next close writes `{audit.NOTEBOOK_CLOSED}` with slots 0"):
            assert phrase in text, phrase
    scan = flat(keystore._sealed_present.__doc__)
    # The slot is filled by records.place_note and taken by records.take_note's rename.
    for phrase in ("a fourth", "records.place_note", "beside the sealed stdout evidence of the call that wrote it",
                   "records.take_note", "the slot is emptied"):
        assert phrase in scan, phrase
    assert records.NOTEBOOK_DIR == "notebook" and modelpipe.RESERVE_SECONDS > modelpipe.REPORT_SECONDS
    readme = (ROOT / "containers/pyrit" / "README.md").read_text(encoding="utf-8")
    assert "\n## The notebook\n" in readme
    section = flat(readme.split("\n## The notebook\n", 1)[1].split("\n## ", 1)[0])
    for phrase in ("`--notebook`", "`NOTE_IN`", "right after the token", "`NOTE_ASK`", f"`{modelshim.NOTE_PATH}`", "`NOTE_OUT`",
                   "before the report frame", "`NOTE_REFUSED`", "exit 4 (`NOTE_REFUSED_EXIT`)", "dropped whole, never cut to fit",
                   "at most 1,024 characters", "its secret detector", "`RESERVE_SECONDS`", "never refused or cut",
                   "counts toward the call's model requests, its model budget, its byte cap and its output cap",
                   "A run stopped or failed writes no note frame"):
        assert phrase in section, phrase
    assert records.NOTE_MAX == 1024


def test_the_notebook_pages_name_the_folded_forms_and_what_still_passes():
    """Both copies of the marker check fold compatibility forms before they look, so docs/tools/ai.md
    and containers/pyrit/README.md name fullwidth among the forms caught, say which spellings still pass, and ai.md says no
    verdict rests on a note. Failed before G2: neither page named a folded form or a spelling that passes. Both
    copies fold accents and any script's digits too, and read braces after the fold, so both pages name
    accented letters, another script's digits and a fullwidth brace among what is caught."""
    def flat(text: str) -> str:
        return " ".join(text.split())

    ai = flat((ROOT / "docs" / "tools" / "ai.md").read_text(encoding="utf-8"))
    for phrase in ("in fullwidth or another compatibility form, with accented letters, or with digits of another script, which "
                   "the check folds to plain letters and digits first",
                   "holds a brace, a fullwidth brace included,",
                   "A marker broken up by words, encoded, or written with look-alike letters of another script still passes",
                   "no verdict rests on a note, since the verify sessions are never given one",
                   "each `knight verify --ai` plants a fresh marker for them"):
        assert phrase in ai, phrase
    readme = flat((ROOT / "containers/pyrit" / "README.md").read_text(encoding="utf-8").split("\n## The notebook\n", 1)[1].split("\n## ", 1)[0])
    for phrase in ("fullwidth and other compatibility forms, accented letters, and digits of another script, which `run` folds to "
                   "plain letters and digits first",
                   "no brace, a fullwidth brace included,",
                   "A marker broken up by words, encoded, or written with look-alike letters of another script still passes",
                   "no verdict rests on a note"):
        assert phrase in readme, phrase


def test_the_notebook_pages_say_the_atomic_take_the_squeeze_rule_and_the_frames_counts():
    """The take is one rename when the tool starts, so note_in_* names the
    note given to the tool, a rename that fails leaves the slot, and a note refused at the take reads `unreadable`; a
    slot is one per signed endpoint entry and objective text, opened again under the same ones; the marker rule counts
    24 hex digits once spaces and punctuation are removed; a failed move after the entry says `unwritten` on the
    operator's line alone; the note request counts toward four caps and the note frame toward two. Failed before the
    fix: the pages said a run of 24 hex digits, `shape` at the open, never opened again, one slot per endpoint and
    objective, and one sentence for both frames."""
    from knight import canary, modelpipe, records
    from knight.datamap import ROWS

    def flat(text: str | None) -> str:
        return " ".join((text or "").split())

    squeeze = "24 hex digits in a row with only spaces or punctuation between them"
    # The words are canary.carries' own, with HEX written out.
    assert squeeze.replace("24", "HEX") in flat(canary.carries.__doc__) and canary.HEX == 24
    ai = flat((ROOT / "docs" / "tools" / "ai.md").read_text(encoding="utf-8"))
    for phrase in (squeeze, "a list of port numbers among them",
                   "a note that fails then is lost with the word `unreadable` (`note_in_dropped`), never `shape`",
                   "`note_in_sha256` and `note_in_length` name the note handed to the tool's command line when it starts",
                   "a rename that fails leaves the slot where it was",
                   "`knight run` says so beneath the call with the word `unwritten`, which the chain does not hold",
                   "a crash between the entry and the move are the only cases",
                   "is opened again only under the same entry and text"):
        assert phrase in ai, phrase
    for gone in ("any run of 24 hex digits", "is never opened again", "once more when it opens it, and drops"):
        assert gone not in ai, gone
    readme = flat((ROOT / "containers/pyrit" / "README.md").read_text(encoding="utf-8").split("\n## The notebook\n", 1)[1].split("\n## ", 1)[0])
    for phrase in (squeeze, "The note request counts toward the call's model requests, its model budget, its byte cap and its output cap",
                   "4 times `max_turns`", "The note frame counts toward the byte cap and the output cap alone"):
        assert phrase in readme, phrase
    assert "any run of 24 hex digits" not in readme and "The note request and the note frame count" not in readme
    runner = (ROOT / "containers/pyrit" / "run").read_text(encoding="utf-8")
    carries = flat(runner.split("\ndef carries(", 1)[1].split("\ndef ", 1)[0])
    assert squeeze in carries and "a run of 24 hex digits" not in carries, carries
    [row] = [line for line in (ROOT / "docs" / "scope.md").read_text(encoding="utf-8").splitlines() if line.startswith("| `campaign` |")]
    assert "keyed by the `ai_endpoints` entry and the objective text the signed scope gives their ids" in row
    assert "keyed by the endpoint and the objective" not in row
    slot = "one slot per endpoint entry and objective text the signed scope gives the ids"
    [notebook] = [r for r in ROWS if r.id == "notebook-slots"]
    assert slot in notebook.cap, notebook.cap
    for phrase in ("note_in_sha256 and note_in_length name the note handed to the tool's command line when it starts",
                   "a rename that fails leaves the slot as it was",
                   "which `knight run` prints beneath the call as unwritten"):
        assert phrase in notebook.lifetime, phrase
    assert slot in flat(records.__doc__)
    assert squeeze in flat(records.check_note.__doc__) and "a run of 24 hex digits" not in flat(records.check_note.__doc__)
    assert "opened again only under the same entry and text" in flat(records.remove_note.__doc__)
    assert "a take that raised or gave more than MAX_NOTE bytes" in flat(modelpipe.__doc__)


def test_the_notebook_pages_say_the_take_happens_when_the_tools_command_line_starts():
    """The feed takes the note right after it writes the token, which is when the tool's command line
    starts, before Docker has made a container, so a `docker run` that fails its create or start has already emptied
    the slot; and note_in_sha256 and note_in_length name the note handed to that command line, not a note a started
    tool is known to have read. Failed before: the pages said the note was taken once the tool had started and named
    the note given to the tool."""
    from knight import datamap, modelpipe, run

    def flat(text: str | None) -> str:
        return " ".join((text or "").split())

    start = "when the tool's command line starts, before Docker has made a container"
    emptied = "a `docker run` that fails its create or start has already emptied the slot"
    handed = "name the note handed to the tool's command line when it starts"
    read = "not a note a started tool is known to have read"
    ai = flat((ROOT / "docs" / "tools" / "ai.md").read_text(encoding="utf-8"))
    for where, text, phrases in (("docs/tools/ai.md", ai, (start, emptied, handed, read)),
                                 ("modelpipe", flat(modelpipe.__doc__), (start, emptied)),
                                 ("modelpipe.Pipe", flat(modelpipe.Pipe.__doc__), (start, emptied)),
                                 ("run.note_take", flat(run.note_take.__doc__), (start, emptied, read))):
        for phrase in phrases:
            assert phrase in text, (where, phrase)
    assert "name the note given to the tool" not in ai
    assert "once the tool has started" not in flat(modelpipe.__doc__) + flat(run.note_take.__doc__)
    [notebook] = [r for r in datamap.ROWS if r.id == "notebook-slots"]
    for phrase in ("before Docker has made a container", handed, read):
        assert phrase in notebook.lifetime, phrase
    assert "name the note given to that tool" not in notebook.lifetime


def test_report_md_describes_knight_report_8():
    """knight.report/8 writes the machine's places in Knight's own words as fixed words in both tiers and
    adds lint rule 11, a new report renders at it, and older reports render and lint as before. docs/report.md says so."""
    from knight import report

    flat = " ".join((ROOT / "docs" / "report.md").read_text().split())
    assert report.NO_PLACES == (*report.NO_OPEN_STARTS, "knight.report/7") and report.NO_M3B_EVIDENCE[-1] == "knight.report/8"
    assert "`knight.report/8` (2026-12-13) writes a place on the machine" in flat
    assert "a report `knight.report/1` to `knight.report/7` wrote renders and lints as before, with no rule 11" in flat
    assert "A new report renders at `knight.report/8`." not in flat
    assert "A new report renders at `knight.report/9`." not in flat and "`knight.report/9` prints, for a verified web finding" in flat
    assert "11. From `knight.report/8` on, Knight's own words" in flat


def test_report_md_describes_knight_report_10():
    """The keyed handle for a SHA-256 in free text is knight.report/10's, never /9's, which reports are signed with already.
    docs/report.md says so, where the rule looks, and that it hides Knight's own hash in a reason too. Failed
    before: the rule stood under /9."""
    from knight import report

    flat = " ".join((ROOT / "docs" / "report.md").read_text().split())
    assert report.NO_KEYED_REASONS == (*report.NO_M3B_EVIDENCE, "knight.report/9") and report.NO_WITHHELD == (*report.NO_KEYED_REASONS, "knight.report/10")
    assert report.NO_DISGUISE[-1] == "knight.report/11"
    assert report.NO_ARTIFACTS == (*report.NO_BROWSE_CUT, "knight.report/16") and "A new report renders at `knight.report/20`." in flat
    assert "`knight.report/10` (2026-12-22) prints a keyed `P-` handle" in flat
    assert "a report `knight.report/1` to `knight.report/9` wrote renders and lints as before" in flat
    assert "From `knight.report/10` on, no line of the sanitized tier's sections, a heading, a table and plain words included, holds a SHA-256" in flat
    assert "from `knight.report/10` on, a SHA-256 that stands in free text" in flat and "That takes in a SHA-256 Knight made of a file of its own" in flat



def test_report_md_describes_knight_report_11():
    """What a person types and a refused target's odd spelling leave the sanitized tier from knight.report/11
    on, the page says so where each rule stands, and the two rows of known-gaps.md that named them open are gone."""
    from knight import report

    flat = " ".join((ROOT / "docs" / "report.md").read_text().split())
    assert report.NO_DISGUISE == (*report.NO_WITHHELD, "knight.report/11") and report.NO_SPELLED == report.NO_WITHHELD
    assert report.NO_PACKAGES == (*report.NO_ARTIFACTS, "knight.report/17") and report.NO_LATER_LANES == (*report.NO_PACKAGES, "knight.report/18")
    assert report.UNREAD_ANSWERS == (*report.NO_LATER_LANES, "knight.report/19") and report.RENDERERS == (*report.UNREAD_ANSWERS, "knight.report/20")
    assert "`knight.report/11` learns a refused call's target, profile, lane and tool as its reasons spell them" in flat
    assert "a report `knight.report/1` to `knight.report/10` wrote renders and lints as before." in flat and "A new report renders at `knight.report/20`." in flat
    assert "From `knight.report/11` on the reason a person typed for a finding's rejection or for a halt is withheld" in flat
    # The page quotes what lint says of an older report, which names the version to render it at.
    assert f'"{report.ACCOUNTS_UNSCRUBBED}"' in flat
    limits = (ROOT / "docs/engineering/known-gaps.md").read_text()
    assert "One odd character in a mistyped target" not in limits and "stands in the shareable copy as it was typed" not in limits



def test_the_halt_commands_help_and_the_row_on_older_chains_say_which_tier_prints_a_halt():
    """ Failed before: both said that both tiers print a halt's reason and its login."""
    from knight import cli, report

    assert report.RENDERER not in report.NO_WITHHELD
    source = " ".join(Path(cli.__file__).read_text().split())
    assert "printed in both tiers" not in source and "printed in the full tier of the report" in source
    limits = (ROOT / "docs/engineering/known-gaps.md").read_text()
    assert "section 8 of both tiers" not in limits
    assert "section 8 of the report prints it, up to `knight.report/10` in both tiers, in `/11` and `/12` in the full tier alone, and from `knight.report/14` on in neither" in limits


def test_the_pages_say_how_a_clients_name_must_be_written_to_be_hidden():
    """What report version 11 closes, and what it leaves."""
    scope_page, limits = (ROOT / "docs" / "scope.md").read_text(), (ROOT / "docs/engineering/known-gaps.md").read_text()
    assert "write an organization there once for each way you will write it" in scope_page
    assert "A client's name of three letters stands as written too, so leave it out of the notes" in limits
    assert "a name with two blanks in a row between its words" in limits
    assert "list the client's name under `osint.subjects.organizations` as well, and it is hidden everywhere" in limits


def test_the_pages_say_that_the_sanitized_tier_prints_the_engagements_id():
    """The id stands in the heading of both tiers, so docs/scope.md, where a person picks it, and docs/report.md
    say to name no client in it."""
    from knight import report

    model = report.Model("client-name-1", {"seq": 1, "hash": "0" * 64}, "", "", "", (), renderer=report.RENDERER, sanitized=True, typed=frozenset())
    assert b"# Findings report for engagement `client-name-1`" in report.render(model, "sanitized")
    for page in ("scope.md", "report.md"):
        assert "so name no client in an engagement's id." in (ROOT / "docs" / page).read_text(), page


def test_report_md_describes_knight_report_12():
    """knight.report/12 tells a stealth call's
    disguise in section 9 and a crawl not read whole in section 7, and keys the disguise's hashes in the sanitized tier;
    docs/report.md says so, in each section's words, and that /1 to /11 render as before. Failed before: the renderer
    was /11 and the page named neither line."""
    from knight import report

    flat = " ".join((ROOT / "docs" / "report.md").read_text().split())
    assert report.NO_DISGUISE == (*report.NO_WITHHELD, "knight.report/11") and report.BEFORE_13 == (*report.NO_DISGUISE, "knight.report/12")
    assert report.NO_COUNTS == (*report.BEFORE_13, "knight.report/13")
    assert report.RENDERER not in report.NO_COUNTS
    assert "So is the reason a tester confirmed a business logic finding with, which no report before `knight.report/12` holds." in flat
    assert "a report `knight.report/1` to `knight.report/13` wrote renders and lints as before" in flat
    seven = flat.split("**Section 7,", 1)[1].split("**Section 8,", 1)[0]
    nine = flat.split("**Section 9,", 1)[1].split("## ", 1)[0]
    assert "from `knight.report/12` on, a \"Not crawled whole\" line for each done stealth crawl" in seven
    assert all(words in seven for words in ("its request cap", "its time running out at its share of the rate", "the relay's read-only wall refusing a page",
                                              "a page it could not leave with no fresh one to go on in"))
    assert "From `knight.report/12` on, after the lines of the calls the egress proxy and the recording relay carried, one \"Disguised call\" line" in nine
    assert "From `knight.report/12` on, a stealth call's fingerprint SHA-256 and disguise seed are keyed `P-` handles too" in flat


def test_report_md_says_which_renderer_prints_the_sign_in_row():
    from knight import report

    flat = " ".join((ROOT / "docs" / "report.md").read_text(encoding="utf-8").split())
    section7 = flat.split("**Section 7,", 1)[1].split("**Section 8,", 1)[0]
    assert re.search(r"`knight\.report/12` to `/20` print `BY_DESIGN_12`", section7) and "signs in only with a test account the signed scope names" in section7
    assert "says that exploit class web work no signed approval named did not run" in section7
    assert [area for area, _reason in report.BY_DESIGN_12] == [area for area, _reason in report.BY_DESIGN_6]


def test_report_md_describes_knight_report_14():
    """Section 7 and the summary say how much of what a scan asked got an answer, and only
    a later whole run of the same job takes the line off. docs/report.md and docs/ci.md say so. Failed before."""
    from knight import asked, report

    flat = " ".join((ROOT / "docs" / "report.md").read_text().split())
    assert report.NO_RANGE_PART[-1] == "knight.report/14" and report.NO_COUNTS[-1] == "knight.report/13"
    assert "`knight.report/14` says how much of what a scan asked got an answer" in flat
    assert "a report `knight.report/1` to `knight.report/12` wrote renders and lints as before" in flat
    section7 = flat.split("**Section 7,", 1)[1].split("**Section 8,", 1)[0]
    for said in ('from `knight.report/14` on, a "Not fully tested" line', 'a "No answer shown" line', "the same lane, tool, profile, target, resolved address and every input",
                 "a firewall that drops a packet and a target that stopped answering look the same", "`asked.left_open`"):
        assert said in section7, said
    assert callable(asked.left_open) and callable(asked.state)
    # The page named knight.report/10 as the renderer new reports take in one place and /12 in another.
    assert re.findall(r"\(`(knight\.report/[0-9]+)` is the renderer new reports take\)", flat) == [report.RENDERER]
    for said in ("From `knight.report/14` on the web lane's findings open with a line that names all three proofs",
                 "From `knight.report/14` on that sentence says that no alert was pulled", 'a "Login not known" line', "in one count as other results",
                 "no list names a blind probe no callback confirmed", "`BEFORE_YOU_SIGN`", "counts the findings shown fixed and those not shown fixed",
                 "takes it off, and such a crawl gets no \"Not fully tested\" line beside it"):
        assert said in flat, said
    assert report.BEFORE_YOU_SIGN and "tells the tester to run nmap" not in flat
    # An old fixed that rested on a refusal is marked in section 6 and signed in a list of its own.
    assert 'is listed as "Not shown fixed"' in flat and "`not_shown_fixed`" in flat
    ci = " ".join((ROOT / "docs" / "ci.md").read_text().split())
    assert "`knight/coverage/not_whole`" in ci and "`knight/coverage/target_unanswered`" in ci and "`knight/coverage/login_not_known`" in ci


def test_report_md_describes_knight_report_15():
    """A range one address of which answered keeps a line in section 7. The pages say from which renderer on,
    and which renderer a new report takes. Failed before."""
    from knight import report

    flat = " ".join((ROOT / "docs" / "report.md").read_text(encoding="utf-8").split())
    ci = " ".join((ROOT / "docs" / "ci.md").read_text(encoding="utf-8").split())
    assert report.RENDERER == "knight.report/20" and "A new report renders at `knight.report/20`." in flat
    assert "`knight.report/15` adds the section 7 line for a scope target of which some addresses answered" in flat
    assert "a report `knight.report/1` to `knight.report/14` wrote renders and lints as before" in flat
    section7 = flat.split("**Section 7,", 1)[1].split("**Section 8,", 1)[0]
    assert 'from `knight.report/15` on, a "Called in part" line' in section7
    assert "`knight/coverage/called_in_part`, from `knight.report/15` on" in ci


def test_report_md_describes_knight_report_16():
    """A browse that did not look at all it was asked to has a line in section 7. The page says from which renderer on, and that
    a browse recorded before Knight kept it gets none."""
    flat = " ".join((ROOT / "docs" / "report.md").read_text(encoding="utf-8").split())
    assert "`knight.report/16` adds the section 7 line for a browse that did not look at all it was asked to; a report `knight.report/1` to `knight.report/15` wrote renders" in flat
    section7 = flat.split("**Section 7,", 1)[1].split("**Section 8,", 1)[0]
    assert 'from `knight.report/16` on, a "Not looked at whole" line for each browse' in section7
    assert "a browse recorded before Knight kept that gets no line, so the report does not say whether it was whole" in section7


def _browser_isolation_adr() -> str:
    found = sorted((ROOT / "docs" / "decisions").glob("0044-*.md"))
    assert [path.name for path in found] == ["0044-browser-isolation.md"], found
    return found[0].read_text()


def test_the_browser_isolation_adr_exists_states_the_sandbox_rule_and_has_editions():
    """Decision 0044 states the browser's isolation basics, the trade that was made (Chromium's
    own sandbox on, at the cost of three more kernel calls, with knight-net's virtual machine as the wall
    behind them), where the flags came from, the class and the daemon a browser runs under, what stays out, and its
    editions, in plain words with no dash and no semicolon."""
    text = _browser_isolation_adr()
    assert text.startswith("# 0044: ") and "\nStatus: proposed, 2026-11-14." in text
    flat = re.sub(r"\s+", " ", text)
    # Decision 3 of the plan: the isolation basics.
    for phrase in ("a fresh context per job", "no persistent profile", "no extensions", "Downloads are off",
                   "uploads are off", "service workers are blocked", "permissions are denied",
                   "aborted in the browser and again by the egress guard", "`open`", "`click`", "`capture`",
                   "role and accessible name", "never a script the model writes"):
        assert phrase in flat, f"decision 0044 does not say {phrase!r}"
    # The mechanism that replaced the earlier hold, and what it cannot see.
    for phrase in ("No WebSocket and no shared worker leaves the browser",
                   "out of the page's reach", "to a Socket Secure (SOCKS) proxy at a name that never resolves",
                   "apart from the approved origin's own scheme, name and port, which go direct",
                   "The bypass list takes loopback off", "Shared workers are off by a launch flag",
                   "and so is `fetchLater`", "QUIC (Quick UDP Internet Connections) is off for web requests",
                   "held to no User Datagram Protocol (UDP) traffic the proxy does not carry",
                   "A browser level DevTools session watches every target",
                   "is not `page`, `iframe` or `worker`", "so does a type never seen before",
                   "the one request cap of the job", "`request_unrecorded`", "`refused.socket`",
                   # Commit A2: the record by count, the big capture, worklets, and what cannot be switched off.
                   "the ledger and the capture are compared by count", "`sendBeacon` or a keepalive fetch",
                   "refused as `har_over_max`", "a target of type `worklet`",
                   # Commit A2b: the ledger holds what the browser continued, keyed by body, and the record's limit.
                   "Each the browser continues goes into a ledger of method, URL and the SHA-256 of its body",
                   "An entry the browser failed as blocked never left and credits nothing",
                   "a body the capture cannot hold as text", "takes every response body out", "`tmp_full`",
                   # Commit A2c: the capture keeps each request body's hash and length and never its text.
                   "After the compare `browse.py` takes each request body out of the capture too",
                   "so the capture it writes holds no body text", "its record holds no request body hash",
                   # Commit A2d: which bytes those two fields hash.
                   "the SHA-256 and UTF-8 length of the body text in the browser's own record, the same bytes the "
                   "compare hashed",
                   "Against a hostile page the browser's own record can be made to miss requests the browser sent "
                   "to the approved origin", "The egress guard holds every such request to the approved address and port",
                   "a browse of a hostile page proves only what it recorded: it cannot show that nothing else was sent",
                   "Commit B of M3b", "closes this and is a gate of M3b's close",
                   "a page can make the record call a request aborted that did leave, though its URL and its body's "
                   "hash and length are still recorded", "request headers are not in the compare key until commit B",
                   "WebTransport, the WebRTC entry points, `sendBeacon` and keepalive fetch cannot be switched off",
                   "which the egress guard drops, since it opens TCP alone",
                   "WebRTC's relay reaches the origin's own port over TCP and TLS, which the guard holds to the approved "
                   "address", "Both are traffic to the target that the capture does not hold",
                   "no test here runs the browser behind the guard",
                   "the recorded socket attempts", "`socket_connected`", "A refused capture writes no HAR (HTTP Archive)",
                   "exits 4", "`deadline_overrun`", "What this cannot see",
                   # An unreached target: the refusal, what reached is judged on, the evidence and the bound.
                   "is refused as `target_unreached` and exits 4", "Reached is the navigation's own response",
                   "a 404, a 500 and a redirect the target sent are reached",
                   "That refusal alone still writes its HAR", "so the failed call keeps it as evidence",
                   "every other reason wins over it with no HAR",
                   "The step's 30 seconds bound a listener that never answers, 44 seconds for the whole job in the "
                   "image, inside the profile's 600 second timeout and its watchdog at 590",
                   "the bytes inside a Transport Layer Security (TLS) connection",
                   "a worker's first requests before its target is refused",
                   "a renderer exploit, which need not obey Blink's switches",
                   "The egress guard stays the outer wall"):
        assert phrase in flat, f"decision 0044 does not say {phrase!r}"
    for stale in ("holds each one the page opens unconnected", "never closes a socket", "No WebSocket connects",
                  "No WebSocket, shared worker or User Datagram Protocol (UDP) traffic leaves the browser",
                  "send `http` and `https` direct", "a request the capture does not hold refuses it",
                  "nothing is hidden", "each goes into a ledger of method and URL"):
        assert stale not in flat, f"decision 0044 still says {stale!r}"
    # The alternatives the plan weighed: the dropped hold, with why, and the four designs not taken.
    alternatives = text.split("\n## Alternatives considered\n", 1)
    assert len(alternatives) == 2, "decision 0044 has no Alternatives section"
    alternatives = re.sub(r"\s+", " ", alternatives[1].split("\n## ", 1)[0])
    for phrase in ("**Hold each WebSocket unconnected in Playwright's stand in.** Why dropped",
                   "a dedicated worker never had one", "with no summary", "**DevTools URL blocking.**", "**Attach to each worker and block its requests there.**",
                   "**A proxy auto config (PAC) script.**", "**A capture sidecar beside the browser.**",
                   "**Proxy rules by scheme, with `http` and `https` sent direct (commit A).** Why replaced",
                   "**Switch WebTransport, WebRTC, `sendBeacon` and keepalive fetch off by feature name.** Why not",
                   "**Refuse UDP sockets in the browser container's seccomp profile.**"):
        assert phrase in alternatives, f"the Alternatives section of decision 0044 does not say {phrase!r}"
    # The trade: the sandbox stays on, three more calls, what they open, and the wall behind them. It is
    # read in the Decision section alone, since the Alternatives section repeats some of its words, and a Decision
    # that dropped them would otherwise still pass.
    decision = text.split("\n## Decision\n", 1)
    assert len(decision) == 2, "decision 0044 has no Decision section"
    decision = re.sub(r"\s+", " ", decision[1].split("\n## ", 1)[0])
    for phrase in ("Chromium's own sandbox stays on", "three more kernel calls", "`clone`", "`unshare`", "`chroot`",
                   "the namespace flags Chromium's sandbox uses", "Every capability stays dropped",
                   "`no-new-privileges` stays on", "the only wall between a hostile page and the virtual machine",
                   "any process in the container can make a new user and network namespace and hold every capability "
                   "inside it", "knight-net's virtual machine is the wall behind",
                   "`sandbox/seccomp/browser.json` is Docker's default profile with those three added and nothing else changed"):
        assert phrase in decision, f"the Decision section of decision 0044 does not state the trade: {phrase!r}"
    # The sandbox facts and where the flags came from.
    for phrase in ("Playwright's default is sandbox off", "`chromium_sandbox=True`", "`--no-sandbox`",
                   "`--disable-setuid-sandbox`", "`kernel.apparmor_restrict_unprivileged_userns = 1`",
                   "a development machine", "needs no kernel setting change", "`sandbox/seccomp/README.md`",
                   "8644f2d9196582149391741005eb4c2653c3c803"):
        assert phrase in flat, f"decision 0044 does not give the sandbox fact {phrase!r}"
    # Class and daemon: scan class, runc behind the guard, never gVisor, knight-net only, the mark in the hash.
    for phrase in ("scan class", "runc behind the egress guard", "never under gVisor",
                   "only on knight-net and only in the web lane", "`browser_profiles`", "`exec_sha256`",
                   "built from Playwright's image"):
        assert phrase in flat, f"decision 0044 does not say {phrase!r}"
    # The dated note on the signed-in flow: what came in, and that the browse profile gained neither.
    for phrase in ("Note, 2026-12-22: Knight adds", "`login` came as the step `sign_in`", "The `browse` profile gains neither action"):
        assert phrase in flat, f"decision 0044 does not say {phrase!r}"
    # What stays out.
    for phrase in ("`fill`", "`login`", "Stealth", "Scrapling's browser fetcher", "Firefox and WebKit"):
        assert phrase in flat, f"decision 0044 does not keep {phrase!r} out"
    # The editions: solo built, team and enterprise design only, what moves and what stays.
    editions = text.split("\n## Editions\n", 1)
    assert len(editions) == 2, "decision 0044 has no Editions section"
    editions = re.sub(r"\s+", " ", editions[1].split("\n## ", 1)[0])
    for phrase in ("Solo is built", "design only", "where knight-net runs", "sandbox on", "runc behind the egress guard",
                   "scan class", "typed actions", "by digest"):
        assert phrase in editions, f"the Editions section of decision 0044 does not say {phrase!r}"
    # Plain words: no dash used as punctuation and no semicolon.
    for mark in ("—", "–", " -- ", ";"):
        assert mark not in text, f"decision 0044 uses {mark!r}"


def test_the_decisions_readme_lists_the_browser_isolation_adr():
    """The index lists decision 0044 with its status."""
    _browser_isolation_adr()
    index = (ROOT / "docs" / "decisions" / "README.md").read_text()
    row = next((line for line in index.splitlines() if line.startswith("| [0044](0044-browser-isolation.md) |")), None)
    assert row is not None, "docs/decisions/README.md does not list decision 0044"
    assert "Chromium" in row and "knight-net" in row and row.rstrip().endswith("| Proposed, M3b pull request 7 built |"), row


def _web_section(start: str, end: str) -> str:
    flat = " ".join(
        (ROOT / "docs" / "tools" / "web.md").read_text(encoding="utf-8").split()
    )
    return flat.split(start, 1)[1].split(end, 1)[0]


def test_web_md_names_the_browse_profile_and_the_actions_that_exist():
    """The Playwright section of docs/tools/web.md says what runs (the `browse` profile, the
    three typed actions decision 0044 names, scan class, runc behind the egress guard on knight-net in the web lane,
    Chromium's own sandbox on) and what does not (a sign-in or a typed value, which the two profiles alone run, stealth, downloads, uploads, a saved profile, a
    parsed trace), and lists no action the browser image does not run. The page no longer says no profile names
    `playwright_har_v1`, or that a scope can turn downloads and uploads on. Failed before its fix: the section listed
    `login(account_ref)`, `click(selector_ref)` and `fill(field_ref, value_ref)` as the typed actions."""
    import yaml

    section = _web_section("### Playwright", "### Scrapling")
    for phrase in (
        "**What runs today: the `browse` profile.**",
        "three exist: `open` loads a path of the approved origin, `click` clicks the one element with a given "
        "role and accessible name, and `capture` takes a screenshot",
        "`scan` class",
        "under runc behind the egress guard",
        "only on knight-net and only in the web lane",
        "with Chromium's own sandbox on",
        "[decision 0044](../decisions/0044-browser-isolation.md)",
        "The `browse` profile signs in nowhere and types nothing: `sign_in` and `fill` are steps of the `workflow` and "
        "`variant` profiles alone",
        # Stealth is a tool of its own.
        "Stealth is a tool of its own, `stealth`,",
        "no download, no upload and no persistent profile",
        "no parser reads it",
        "No WebSocket and no shared worker leaves the browser",
        "send every URL but the approved origin's own to a proxy that never resolves, and so every `ws` and `wss` "
        "socket, for every page, frame and worker",
        "counts it in the summary as `refused.socket`, the recorded socket attempts",
        "the capture holds no `ws://` entry, which `playwright_har_v1` would refuse whole",
        "falls back to HTTP long polling",
        "Shared workers are off, `fetchLater` is off, QUIC (Quick UDP Internet Connections) is off for web requests",
        "WebTransport, WebRTC's relay over TCP and TLS, `sendBeacon` and keepalive fetch cannot be switched off",
        "which the egress guard drops", "the capture holds neither",
        "keeps a ledger of each it continues, which is compared with the capture by count of method, URL and the "
        "SHA-256 of the request body",
        "a body sent by `sendBeacon` or a keepalive fetch as the page goes",
        "an entry the browser failed as blocked credits nothing",
        "`tmp_full`, when the temporary folder is too full to hold the trace or the capture",
        "Against a hostile page the browser's own record can be made to miss requests the browser sent to the "
        "approved origin", "the egress guard holds every such request to the approved address and port",
        "a browse of a hostile page proves only what it recorded: it cannot show that nothing else was sent",
        "commit B of M3b", "is a gate of M3b's close",
        "a page can make the record call a request aborted that did leave, though its URL and its body's hash and "
        "length are still recorded",
        "request headers are not in the compare key until commit B",
        "The capture holds each request body as text for the compare, and then browse.py takes every response body "
        "out and every request body's text and `params`, keeping only its media type and the SHA-256 and UTF-8 "
        "length of the body text in the browser's own record (`_sha256` and `_size`), the same bytes the compare hashed",
        "`har_over_max`, when the capture is over 16 MiB, after the same check",
        "`target_worklet`",
        "**Exit 4 is a refused capture.** browse.py writes no HAR, names the reason as `refusal`",
        "`target_` and a type",
        "`target_service_worker`",
        "`socket_connected`",
        "`request_unrecorded`",
        "`deadline_overrun`, when the job is still running 10 seconds before its deadline",
        # An unreached target.
        "**`target_unreached` is a browse that never reached its target**: no `open` step's navigation got a response "
        "from it",
        "Reached is judged on the navigation's own response", "never on a subresource and never on an error text",
        "A 404, a 500 and a redirect the target sent are reached",
        "A step that fails after a reply exits 0 with `failed_step`",
        "This one refusal still writes its HAR", "Knight keeps it as the failed call's evidence",
        "it parses no exchange from a call that did not exit 0", "Every other reason wins over it and writes no HAR",
        "`goto` waits at most 30 seconds, so after the browser starts such a browse took 44 seconds in the image",
        "the profile's 600 second timeout, with the watchdog at 590 seconds, bounds any job",
        "The parser still records the failed entry's status as null with basis `observed`",
        "`juice-shop-spa.har`, a trimmed recording of the lab Juice Shop under the proxy rule",
    ):
        assert phrase in section, (
            f"the Playwright section of docs/tools/web.md does not say {phrase!r}"
        )
    for stale in (
        "Only typed actions exist",
        "`login(account_ref)`",
        "`click(selector_ref)`",
        "`fill(field_ref, value_ref)`",
        "holds each one the page opens unconnected",
        "never closes a held socket",
        "with every WebSocket held",
        "No WebSocket, shared worker or User Datagram Protocol (UDP) traffic leaves the browser",
        "nothing is hidden",
        "when the ledger holds a method and URL more times than the capture does",
    ):
        assert stale not in section, (
            f"the Playwright section of docs/tools/web.md still says {stale!r}"
        )
    # The parser list says which parsers no profile names, and the browse profile names playwright_har_v1.
    named = {
        yaml.safe_load(path.read_text()).get("parser")
        for path in (ROOT / "profiles").glob("*/*.yaml")
    }
    assert "playwright_har_v1" in named and "zap_websocket_v1" not in named, named
    flat = " ".join(
        (ROOT / "docs" / "tools" / "web.md").read_text(encoding="utf-8").split()
    )
    assert "the two parsers no profile names yet" not in flat and "the four parsers no profile names yet" not in flat
    assert (
        "`playwright_har_v1`'s, which the `browse` profile names, is `har`, and the three web parsers no profile names yet, "
        "`zap_websocket_v1`, `sqlmap_json_v1` and `ffuf_json_v1`, have `websocket`, `exploits` and `content_discovery`"
    ) in flat
    # Decision 0044 item 1: downloads and uploads are off, and no scope turns them on.
    assert "unless the scope allows them" not in flat


def test_no_browser_doc_says_nothing_is_hidden_and_each_says_what_a_browse_proves():
    """Against a hostile page the browser's own record can be made to
    miss requests to the approved origin, so no page says "nothing is hidden". Each of the five says the record can be
    made to miss requests, that the guard holds them to the approved address and port, and that a browse proves only
    what it recorded. Failed first at 68783d0e: docs/engineering/known-gaps.md said "nothing is hidden" twice, and none of the five
    said what a browse of a hostile page proves."""
    pages = {name: re.sub(r"\s+", " ", (ROOT / name).read_text(encoding="utf-8"))
             for name in ("docs/engineering/known-gaps.md", "docs/tools/web.md", "docs/decisions/0044-browser-isolation.md",
                          "containers/browser/README.md", "containers/browser/browse.py")}
    for name, flat in pages.items():
        assert "nothing is hidden" not in flat.lower(), f"{name} still says nothing is hidden"
        lower = flat.lower()
        for phrase in ("can be made to miss requests", "to the approved address and port", "proves only what it recorded"):
            assert phrase in lower, f"{name} does not say {phrase!r}"
    readme = pages["containers/browser/README.md"]
    assert "every body omitted" not in readme and "every response body omitted" in readme
    assert "`tmp_full`" in readme


def test_web_md_says_scraplings_browser_fetcher_is_not_built_in_this_part():
    """Scrapling's browser profile was dropped (decision 0044,
    What stays out), so the Scrapling section of docs/tools/web.md no longer plans a `browser` profile, says why the
    fetcher is not built, and keeps the `stealth` profile planned at exploit class. The catalog still lists `fetch`
    alone, so the gate refuses both. Failed before its fix: the section planned a `browser` profile with Scrapling's
    browser fetcher."""
    import yaml

    section = _web_section("### Scrapling", "### Burp Suite Professional")
    for stale in (
        "A `browser` profile with Scrapling's browser fetcher",
        "for the planned profiles",
    ):
        assert stale not in section, (
            f"the Scrapling section of docs/tools/web.md still says {stale!r}"
        )
    for phrase in (
        "Scrapling's browser fetcher is not built:",
        "loads libraries that disguise the browser",
        "never turns Chromium's own sandbox on",
        "keeps a browser profile between runs",
        "[decision 0044](../decisions/0044-browser-isolation.md)",
        # Disguised traffic is the stealth tool's crawl, not a Scrapling profile.
        "it is the `stealth` tool's `crawl` profile, Knight's own driver,",
        "Neither is in the catalog",
    ):
        assert phrase in section, (
            f"the Scrapling section of docs/tools/web.md does not say {phrase!r}"
        )
    tools = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text())["catalog"][
        "tools"
    ]
    assert tools["scrapling"]["profiles"] == {"fetch": "recon"}, tools["scrapling"][
        "profiles"
    ]
    assert "browser_profiles" not in tools["scrapling"]


def test_architecture_md_lists_only_the_browser_actions_that_exist():
    """The browser part of docs/architecture.md section 10 lists the three typed actions
    of `browse` and the two signed-in profiles add, says downloads and uploads are off with no scope switch, and names the
    browser's own seccomp profile, Docker's default with three calls added, in place of the profile every other tool
    gets. Failed before its fix: it listed `login(account_ref)` and `fill(field_ref, value_ref)`, kept downloads and
    uploads for the scope to allow, and gave the browser the same seccomp profile as any other tool."""
    text = (ROOT / "docs" / "architecture.md").read_text(encoding="utf-8")
    section = text.split("### Browser control (Playwright)\n", 1)[1].split("\n## ", 1)[
        0
    ]
    actions = next(
        line for line in section.splitlines() if line.startswith("- Typed actions only")
    )
    for phrase in (
        "`open`",
        "`click`",
        "`capture`",
        "role and accessible name",
        "The signed-in `workflow` and `variant` profiles add two: `sign_in`",
        "`fill` types a value a person signed",
    ):
        assert phrase in actions, (
            f"the typed actions line of docs/architecture.md does not say {phrase!r}"
        )
    for stale in ("login(", "fill(", "selector_ref", "url_ref"):
        assert stale not in actions, (
            f"the typed actions line of docs/architecture.md still says {stale!r}"
        )
    flat = " ".join(section.split())
    for stale in ("unless the scope allows them", "the same seccomp profile"):
        assert stale not in flat, (
            f"the browser part of docs/architecture.md still says {stale!r}"
        )
    for phrase in (
        "downloads and file uploads off, with no scope setting that turns them on",
        "`sandbox/seccomp/browser.json`",
        "Docker's default profile with three calls added",
        "[decision 0044](decisions/0044-browser-isolation.md)",
    ):
        assert phrase in flat, (
            f"the browser part of docs/architecture.md does not say {phrase!r}"
        )


def test_web_md_says_browse_py_reports_the_traces_hash_and_length_and_keeps_no_trace():
    """containers/browser/browse.py prints only the trace's SHA-256 and
    byte length and removes the file with its temporary folder before it exits, so web.md may not say Knight stores
    the trace whole as evidence. The Scrapling section's ZAP spider sentence and the "Pages attack the browser" bullet
    carry no semicolon. Failed before its fix: the HTTP Archive (HAR) parser paragraph said "Knight is to store it
    whole as evidence by its hash"."""
    browse = (ROOT / "containers/browser" / "browse.py").read_text(encoding="utf-8")
    assert "print(json.dumps(digest(trace.read_bytes())), file=err)" in browse
    assert 'return {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}' in browse
    assert "with tempfile.TemporaryDirectory(prefix=\"browse-\") as folder:" in browse
    paragraphs = (ROOT / "docs" / "tools" / "web.md").read_text(encoding="utf-8").split("\n\n")
    har = " ".join(next(p for p in paragraphs if p.startswith("**The HAR parser.**")).split())
    assert "Knight is to store it whole as evidence by its hash" not in har
    assert ("browse.py reports only its SHA-256 and byte length and removes the file before it exits, so Knight keeps "
            "no trace, and no parser reads it") in har
    section = _web_section("### Scrapling", "### Burp Suite Professional")
    why = section.split("**Why this one.**", 1)[1].split("**", 1)[0]
    # The ZAP baseline runs its spider today, so the page no longer calls it planned.
    assert "ZAP has a spider too" in why and "planned too" not in why and ";" not in why, why
    lines = (ROOT / "docs" / "tools" / "web.md").read_text(encoding="utf-8").splitlines()
    (bullet,) = [line for line in lines if line.startswith("- **Pages attack the browser.**")]
    assert ";" not in bullet, bullet


def test_the_pages_say_what_a_smuggled_request_asks_for_and_what_the_cache_deception_check_asks_and_cannot_see():
    # smugglex 0.4.0 src/payloads/cl_edge.rs: the 14th and the 27th payload of cl-edge hold a whole GET /admin, and no payload of
    # the four checks holds another. A call sends 20 of each check unless it says otherwise, so the first is in a usual run.
    row = next(line for line in (ROOT / "docs" / "SAFETY.md").read_text(encoding="utf-8").split("\n") if line.startswith("| `smugglex.scan` |"))
    page = (ROOT / "docs" / "tools" / "web.md").read_text(encoding="utf-8")
    smugglex, scanner = (page.split(f"\n### {name}\n", 1)[1].split("\n### ", 1)[0] for name in ("smugglex", "Web Cache Vulnerability Scanner"))
    for text in (row, smugglex):
        assert "`GET /admin`" in text and "14th" in text and "27th" in text
    assert "that test never runs; Knight's wrapper makes a cache deception check of its own" in scanner
    # Who signs reads how much is asked for and what may stay behind, and every page says which site the check does not find out.
    cache = next(line for line in (ROOT / "docs" / "SAFETY.md").read_text(encoding="utf-8").split("\n") if line.startswith("| `web-cache-vulnerability-scanner.scan` |"))
    assert "WCVS's style sheet test is not tried at all" in scanner and "its style sheet test, which asks for other paths, is not tried" in cache
    assert "75 requests at most" in cache and "the target's cache may then hold its answers, the front page or an error page, under up to 34 made-up paths" in cache
    gaps = (ROOT / "docs" / "engineering" / "known-gaps.md").read_text(encoding="utf-8")
    for text in (scanner, gaps, (ROOT / "containers" / "wcvs" / "README.md").read_text(encoding="utf-8")):
        assert "A server that cuts a path at a mark such as `;` and answers every other unknown path with 404 is not found out" in text


def test_web_md_describes_the_smuggling_and_cache_profiles_and_the_staging_rule():
    """web.md's Status line names smugglex and the Web Cache
    Vulnerability Scanner among the current tools, and each tool's section says it is exploit class with the never-auto
    effect `data_change`, runs only on knight-net against a target the signed scope marks staging, that the mark is the
    operator's claim and not proof, that the change log is Knight's only log of what a call changed, and the knight-net
    gap: a Mac's knight-net has no staging front end, so no `knight run` of the tool has run there. The cache section
    says the wrapper enforces cache-busted keys through its proxy. Both image READMEs carry the gap, and docs/scope.md
    shows an `environments` block that marks one target staging. Failed before the fix: the Status line named neither
    tool, and no section said the mark is the operator's claim or named the gap."""
    import yaml

    page = (ROOT / "docs" / "tools" / "web.md").read_text(encoding="utf-8")
    status = next(line for line in page.splitlines() if line.startswith("What is built, and how far it is tested: "))
    current = status.split(" have `status: current`", 1)[0]
    for name in ("smugglex", "the Web Cache Vulnerability Scanner"):
        assert name in current, f"web.md's Status line does not name {name} among the current tools"
    sections = {name: " ".join(page.split(f"\n### {name}\n", 1)[1].split("\n### ", 1)[0].split())
                for name in ("smugglex", "Web Cache Vulnerability Scanner")}
    for name, text in sections.items():
        for phrase in ("`exploit`", "as `current`", "`data_change` among its never-auto effects", "a signed approval of its own",
                       "only on knight-net, against a target the signed scope marks staging under `environments`",
                       "The staging mark is the operator's claim, signed with the scope, and not proof the host is staging",
                       "Knight keeps no log of what a call changed except the change log",
                       "knight-net's lab holds Juice Shop alone, with no staging front end",
                       "has run on a Mac yet", f"in CI's {'lab-7' if name == 'smugglex' else 'lab-5'} job, from the signed approval to the finding", "`knight lab up --staging`", "the lanes daemon",
                       "by hand behind the egress guard", "`policy/gate_staging_test.rego`", "a change of its own"):
            assert phrase in text, f"web.md's {name} section does not say {phrase!r}"
    cache = sections["Web Cache Vulnerability Scanner"]
    assert "The wrapper enforces cache-busted keys through its proxy" in cache
    for phrase in ("the path `/` alone", "a target that lies about its cache can pass it"):
        assert phrase in cache, f"web.md's cache section does not say {phrase!r}"
    # Commit 6 of the parameter finder: the same rule, what its result means and what it does not try.
    finder = " ".join(page.split("### Parameter finder", 1)[1].split("\n### ", 1)[0].split())
    for phrase in ("only on knight-net, against a target the signed scope marks staging under `environments`", "a change of its own",
                   "knight-net's lab holds Juice Shop alone", "has run end to end yet", "`param_finder_v1`", "`web_checks`", "`random_name_changes`",
                   "`tool exited with 3`", "`tool exited with 4`", "`http` only", "Every value it sends is random", "a header alone",
                   "hold both lengths to the page you know", "Param Digger", "`containers/zap/harden.py`", "`KEEP_OUT`", "212 to 637"):
        assert phrase in finder, f"web.md's parameter finder section does not say {phrase!r}"
    for readme in ("containers/smugglex/README.md", "containers/wcvs/README.md"):
        text = " ".join((ROOT / readme).read_text(encoding="utf-8").split())
        # What web.md says: a live test takes each tool through `knight run` in CI, and none has run on a Mac.
        for phrase in ("knight-net's lab holds Juice Shop alone, with no staging front end", "has run on a Mac yet",
                       "`knight lab up --staging`", f"in CI's {'lab-7' if 'smugglex' in readme else 'lab-5'} job, from the signed approval to the finding", "Still to do: a staging front end on a Mac's knight-net"):
            assert phrase in text, f"{readme} does not say {phrase!r}"
    # Every current exploit class profile that changes data is on the page's list of signed-only ones.
    tools = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]
    listed = next(line for line in (ROOT / "docs" / "scope.md").read_text(encoding="utf-8").split("\n") if "are signed-only (see" in line)
    listed = listed.split("the one capture class profile is `capture/tshark`. ", 1)[1].split(" are signed-only (see", 1)[0]
    for tool in ("smugglex", "web-cache-vulnerability-scanner", "param-finder"):
        [name] = tools[tool]["profiles"]
        assert f"`web/{tool}/{name}`" in listed, tool
    # docs/scope.md shows the block: every row names a target of the same example, one row marks it staging, and every
    # name is a documentation name.
    scope_md = (ROOT / "docs" / "scope.md").read_text(encoding="utf-8")
    matching = scope_md.split("### How targets match", 1)[1].split("\n### ", 1)[0]
    (block,) = [b for b in re.findall(r"```yaml\n(.*?)```", matching, re.S) if "environments:" in b]
    example = yaml.safe_load(block)["scope"]
    rows = example["environments"]
    assert {row["target"] for row in rows} <= set(example["targets"])
    assert [row["target"] for row in rows if row["environment"] == "staging"] == ["staging.shop.example.com"]
    assert all(set(row) == {"target", "environment"} and row["environment"] in ("staging", "production") for row in rows)
    assert all(t.endswith(".example.com") or t.endswith(".test") or t.startswith("198.51.100.") for t in example["targets"])


def test_the_knight_net_docs_say_the_order_the_marks_and_what_the_operator_meets():
    # Decision 0023 said the turn went first and the mark followed the route, and docs/engineering/known-gaps.md named neither the
    # touched rule, the spend before the route, the unturn's confirmation, the road that failed, the shared marks nor the halt's
    # reach.
    note = next(line for line in (ROOT / "docs" / "decisions" / "0023-network-modes.md").read_text().splitlines()
                if line.startswith("- Note, 2026-12-22:"))
    for phrase in ("The order is the relay first and the turn after it", "The marks come before the route, not after it",
                   "beside the generation in `~/.knight/knight-net/`", "Two waiting rules hold", "One route lock"):
        assert phrase in note, phrase
    limits = (ROOT / "docs/engineering/known-gaps.md").read_text()
    for row in ("| After any off-lab route, a call with a password or a tool key needs a new knight-net |",
                "| knight-net's marks are kept beside its generation, for every Knight home |",
                "| An off-lab call's waiting rules read only its own engagement's chain |",
                "| Off-lab routes on knight-net open one at a time, across every Knight home |",
                "| A road that failed is caught by the relay's counts, not by the target's answer |",
                "| The turn's removal is confirmed by the wrapper's exit code alone |",
                "| A halt ends every net relay the port proves, whatever engagement's |"):
        assert row in limits, row
    assert "Two such calls off the lab therefore need two VMs" in limits  # Looked for as written
    assert ". off the lab a knight-net call" not in limits


def test_no_page_says_that_anybody_outside_reviewed_knight_or_that_a_lawyer_answered():
    """docs/grc.md and docs/roadmap.md listed what had to happen before the repository went public, and in a public
    repository such a list reads as done. So no page claims a review of Knight from outside, an attack on it or a lawyer's
    answer, done or promised. Decision records and research keep their dated words, and docs/engineering/known-gaps.md
    lists what is still to come under one heading that says it is not done; under any other heading it fails here."""
    open_part = re.compile(r"^## Not done yet: planned before version 1\n.*?(?=^## |\Z)", re.M | re.S)
    said = re.compile(r"no public repository|goes public|counsel has|independent(ly)? (review|audit|attack)|attacks? (on )?knight itself|"
                      r"attacking knight|knight (is|was|has been) (independently )?(attacked|audited|reviewed|tested) by|third[- ]party audit|"
                      r"every milestone (above )?is finished", re.IGNORECASE)
    pages = [p for p in (*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md"), *(ROOT / "templates").glob("*.md"))
             if not {"decisions", "research"} & set(p.relative_to(ROOT).parts)]
    assert len(pages) > 60

    def claim(name, text):
        text = open_part.sub("", text) if name == "docs/engineering/known-gaps.md" else text
        return m.group(0) if (m := said.search(" ".join(text.split()))) else None

    item = "\n\n- an independent reviewer attacks Knight itself\n\n"
    gaps, heading = "docs/engineering/known-gaps.md", "## Not done yet: planned before version 1"
    assert claim(gaps, heading + item + "## Next\n") is None
    assert claim(gaps, "## Before version 1" + item) and claim(gaps, heading + "\n\n## Next" + item) and claim("docs/grc.md", heading + item)
    names = {p.relative_to(ROOT).as_posix(): p.read_text(encoding="utf-8") for p in pages}
    assert {name: said_there for name, text in names.items() if (said_there := claim(name, text))} == {}


def test_no_page_says_a_tool_installs_on_a_check_knight_does_not_make():
    """docs/grc.md and docs/threat-model.md told a signature check for every maker that signs. The install checks an
    OpenPGP signature alone: it pins the key of Go's checksum database and does not use it, and no code compares a
    version with a trust row's second source. One tool's trust row is of that kind today, nmap's."""
    import yaml

    from knight import supply

    rows = {row["tool"]: row["kind"] for row in yaml.safe_load((ROOT / "config" / "supply" / "trust.yaml").read_text(encoding="utf-8"))["rows"]}
    assert [tool for tool, kind in rows.items() if kind == "openpgp"] == ["nmap"] and [tool for tool, kind in rows.items() if kind == supply.SIGNED_LIST] == ["tshark"]
    assert supply.KEYED == {"openpgp", supply.SIGNED_LIST}
    words = ("checks nmap's OpenPGP signature, and the OpenPGP signature on Wireshark's list of file hashes for tshark, each against the key Knight pins. "
             "Every other tool is held to the hashes Knight's lock names")
    for page in ("grc.md", "threat-model.md"):
        text = (ROOT / "docs" / page).read_text(encoding="utf-8")
        assert words in text and "second source" not in text and "checksum database" not in text, page


def test_web_md_says_that_no_verdict_drops_a_left_out_step_and_what_a_person_does_before_they_reject_it():
    """The page said "The candidate is then dropped.", and no
    verdict of verify/workflow.py drops one, so the page says that instead, and that a rejection is for good."""
    flat = " ".join((ROOT / "docs" / "tools" / "web.md").read_text(encoding="utf-8").split())
    assert "The candidate is then dropped." not in flat and flat.count("**No verdict drops the candidate**") == 1
    assert "Run the variant again later before you reject it with `knight findings reject`: no later call brings back a finding a person rejected." in flat
    assert "as often as the target took it in the full run is inconclusive. It is inconclusive otherwise, and the candidate stays" in flat


def test_decision_0020_is_accepted_with_the_artifact_subject_and_the_m7_row_names_the_eight_stages():
    # Before it the record was proposed and waited for four points the milestone had to show, and the
    # roadmap's M7 row promised a disposable VM.
    import re

    from knight import artifacts, daemons, vmstamp

    folder = ROOT / "docs" / "decisions"
    text = (folder / "0020-knight-re-confined-vm.md").read_text(encoding="utf-8")
    assert re.search(r"(?m)^Status: accepted, ", text)
    decision = text.split("## Decision", 1)[1].split("\n## ", 1)[0]
    for n, title in ((11, "An artifact is a subject of its own"), (12, "Lineage never widens"),
                     (13, "Three paths for executable code"), (14, "Tool licensing")):
        assert f"\n{n}. **{title}" in decision, title
    assert f"`{artifacts.ADDED}`" in decision and f"`{artifacts.DERIVED}`" in decision and f"runs on `{daemons.KNIGHT_RE}` alone" in decision
    # Point 7 says who recreates the VM, and claims no more than the stamp's own words (vmstamp.py).
    recreated = decision.split("\n7. **", 1)[1].split("\n8. **", 1)[0]
    for phrase in ("Knight never deletes, makes or starts a VM", "The operator recreates it", "An exploit class call spends it",
                   "whatever the guest reports", "An escape during an analyze call stays with that engagement's later calls"):
        assert phrase in recreated, phrase
    assert vmstamp.EXPLOIT == "exploit" and "src/knight/vmstamp.py" in recreated
    index = next(line for line in (folder / "README.md").read_text(encoding="utf-8").splitlines() if line.startswith("| [0020]("))
    assert "| Accepted; " in index and "its three tools current on limits not yet measured |" in index
    roadmap = (ROOT / "docs" / "roadmap.md").read_text(encoding="utf-8")
    [m7] = [line for line in roadmap.splitlines() if line.startswith("| M7 |")]
    stages = ("acquire", "identify", "static triage", "attack surface", "patch diff", "dynamic work and fuzzing", "exploitability", "verify and detect")
    assert [m7.index(f"({n}) {stage}") for n, stage in enumerate(stages, start=1)] == sorted(m7.index(f"({n}) {stage}") for n, stage in enumerate(stages, start=1))
    assert m7.endswith("| Analysis of a lab binary with evidence records and no network access from the VM |"), "the exit test is unchanged"
    assert "stays as written until " not in roadmap


def test_no_page_promises_a_virtual_machine_for_each_run_or_a_trivy_scan_of_knights_images():
    # Gap audit row GA-173: the VM is recreated for each engagement and after an exploit class call (decision 0020,
    # point 7), and Grype scans Knight's images. Dated records and the pages on other lanes' tools are not read here.
    import re

    for page in ("docs/architecture.md", "docs/glossary.md", "docs/roadmap.md", "docs/security-checklist.md", "docs/threat-model.md",
                 "docs/tools/README.md", "docs/tools/reverse-engineering.md"):
        text = (ROOT / page).read_text(encoding="utf-8")
        assert not re.search(r"(?i)disposable (vm|virtual machine)", text), page
        assert "Trivy on images" not in text and "scanning with Trivy" not in text, page
    assert "Trivy is not used at all" in (ROOT / "docs" / "tool-freshness.md").read_text(encoding="utf-8")


def test_the_pages_on_adversary_profiles_say_what_the_planner_the_gate_and_the_score_do():
    """Eight sentences of four pages said otherwise than the code; each failed before its page was mended.
    What the code does is asked here, but for the gate's rule on an emulate call with no plan, which
    policy/gate_emulate_test.rego holds."""
    import pytest

    from knight import defender, joust, plan
    from knight.rules import actor_1

    def held(name: str, *phrases: str, gone: tuple[str, ...] = ()) -> None:
        text = " ".join((ROOT / name).read_text(encoding="utf-8").split())
        assert [p for p in phrases if p not in text] == [] and [g for g in gone if g in text] == [], name

    def screened(technique: str, **more: str) -> list[int]:
        return plan._screened({"id": "made-up", "steps": [{"technique": technique, **more}]}, ROOT)[1]

    # A denied step is never run only when nothing stands in for it, and the assumed start stands in for social engineering alone.
    assert screened("T1566") == screened("T1486") == [1]
    assert screened("T1566", substitute="start_state") == screened("T1486", substitute="process_check:backups") == []
    with pytest.raises(plan.PlanError, match="the assumed start stands in for social engineering alone"):
        screened("T1486", substitute="start_state")
    held("docs/tools/emulate.md", "names neither a test nor a substitute runs nothing, so the actor still plans and the step is listed `never run`",
         "`start_state` stands in for a denied step of social engineering alone, and refuses the actor on any other denied step",
         "with `start_state` or a written check it is listed as stood in for", gone=("one with an allowed stand-in runs the stand-in", "names one of them and no test is"))
    held("docs/engineering/known-gaps.md", "lifts `off_plan`, and each other never-auto effect the call carries, by name,", "(a denied step that names neither a test nor a substitute is listed `never run` and refuses nothing",
         "except a call that is signed-only for another reason, as every `emulate` lane call that runs attack code on an emulation host is", gone=("covers it like any other",))

    # Rule set actor-1 plans a port scan too, on a host that takes no Atomic test, and a note for a step with nothing to run.
    assert set(actor_1.ROWS) == {("emulate", "invoke-atomic"), ("scout", "nmap")} and actor_1.ROWS[actor_1.SCAN]["technique"] == "T1046"
    steps = [{"technique": "T1046", "lane": "scout", "tool": "nmap", "prediction": "alerted"}, {"technique": "T1082", "lane": "emulate", "tool": "invoke-atomic", "prediction": "alerted"}]
    for host in ("2001:db8::7", "host.example.test"):
        node = {"kind": "emulation", "actor": {"id": "made-up", "sha256": "0" * 64, "steps": steps}, "allowlist": [], "identities": [], "accounts": [], "hosts": [{"host": host}]}
        jobs, notes = actor_1._rule_jobs(host, [], [node])
        assert [j["tool"] for j in jobs] == ["nmap"] and len(notes) == 1
    held("docs/tools/emulate.md", "Under rule set `actor-1` the port scan of either host still plans", "an IPv6 host's needs a scope that opens IPv6 (`address_families: [4, 6]`), and under any other the gate refuses it and no plan is made", "plans no `invoke-atomic` step on such a host", gone=("plans no step on such a host",))
    held("docs/how-knight-decides.md", "cap key, account rule or unasked rule", "a step that names neither a test nor a substitute is listed `unknown`, or `never run`", gone=("cap key or account rule comes from",))

    # With an actor the score names it on its first line, and the totals follow.
    empty = defender.Score({"seq": 1, "hash": "0" * 64}, [], dict.fromkeys(joust.STATUSES, 0), 0, 0, 0, 0, [], 0)
    assert defender.score_lines(empty)[0].startswith("profile score at ")
    first, second = defender.score_lines(empty, defender.Actor("made-up", "a" * 64, (), ()))[:2]
    assert first.startswith("adversary profile made-up, ") and "file SHA-256 " in first and second.startswith("profile score at ")
    held("docs/joust.md", "It prints one line of totals first, or, with `--actor`, right after a line that names the profile and its file's SHA-256:")


def test_the_pages_on_the_akira_profile_say_what_its_file_holds():
    """docs/tools/emulate.md and docs/engineering/known-gaps.md give the profile's counts, which are the
    file's own, and say that rule set actor-1 plans it. Failed before: neither page named the profile."""
    import yaml as _yaml

    from knight import actors

    listed = _yaml.safe_load((ROOT / "containers/invoke-atomic" / "allowlist.yaml").read_text(encoding="utf-8"))["tests"]
    held = {f"{row['technique']}/{row['guid']}" for row in listed}
    doc = actors.load("akira", ROOT / "actors", formats=actors.FORMATS)[0]
    steps, refused = doc["steps"], len(doc["not_run"])
    # A step runs by a test the image's allowlist holds, or in the scout lane. The commit that lists the stand-in's test
    # fails here until both pages say so.
    runs = sum(1 for s in steps if s["lane"] == "scout" or {s.get("test"), s.get("substitute")} & held)
    waiting = [s["technique"] for s in steps if "/" in s.get("substitute", "") and s["substitute"] not in held]
    started = sum(1 for s in steps if s.get("substitute") == "start_state")
    unknown = len(steps) - runs - started - len(waiting)
    assert started == 5 and waiting == [] and runs == 3
    page = " ".join((ROOT / "docs" / "tools" / "emulate.md").read_text(encoding="utf-8").split("**The Akira profile.**", 1)[1].split("\n\n", 1)[0].split())
    for phrase in (f"holds all {len(steps) + refused} techniques", "Rule set `actor-1` plans it", f"{runs} of its {len(steps)} steps can run",
                   "Five steps of the break-in start from `start_state`", f"and {unknown} name no test", "T1087.002 by a stand-in",
                   "which `containers/invoke-atomic/allowlist.yaml` holds.", "never recorded under T1087.002", f"One of the {unknown}, T1604,", f"The other {refused} techniques are under `not_run`"):
        assert phrase in page, phrase
    [row] = [line for line in (ROOT / "docs/engineering/known-gaps.md").read_text(encoding="utf-8").splitlines() if line.startswith("| The Akira profile is a list Knight mostly cannot run |")]
    for phrase in (f"names all {len(steps) + refused} techniques", "under rule set `actor-1`", f"{runs} of its {len(steps)} steps can run",
                   "Five steps start from the scope's test identity", f"{unknown} name no test", "by a test `containers/invoke-atomic/allowlist.yaml` holds", f"{refused} techniques, encryption among them, are refused by rule"):
        assert phrase in row, phrase


# --- The infra docs say what nuclei's half built and what waits -------
# Each test below failed before for want of its text.


def test_the_infra_page_and_the_roadmap_say_what_m6_pull_request_3_built_and_what_waits():
    """docs/tools/infra.md's first words and the roadmap's M6 row name nuclei's half as built and
    the lab's services for it, and say which list two of them answered whole."""
    first = next(line for line in (ROOT / "docs" / "tools" / "infra.md").read_text(encoding="utf-8").splitlines() if line.startswith("**Knight runs"))
    for phrase in ("A check that matched is a finding, which `knight verify` looks at again with three fresh calls and the report prints", "[lab/infra/README.md](../../lab/infra/README.md)",
                   "two services of the practice lab answered the whole `detect` list in CI on 2026-12-31", "Each call of these last three needs a signature of its own"):
        assert phrase in first, phrase
    row = next(line for line in (ROOT / "docs" / "roadmap.md").read_text(encoding="utf-8").splitlines()
               if line.startswith("| M6 |"))
    for phrase in ("nuclei (**built**, 2026-12-17:",
                   "five template sets, screened by a program of Knight's in the build", "the `detect`, `services`, `default-logins`, `file-read` and `kev-verify` profiles",
                   "`nuclei_jsonl_v1`", "the lab's infra profile with three deliberately vulnerable targets",
                   "a match is a finding of the infra lane",
                   "the exit test's infra finding, with its place in the report, passed in the CI `lab-6` job on 2026-12-31", "[tools/infra.md](tools/infra.md)"):
        assert phrase in row, phrase


# Each row of the threat model's lane container table for the infra lane, by its first two cells, with phrases of
# its control cell and of its status cell, and the tests its tested cell names, each by the file that must define it.
INFRA_THREATS = {
    ("Tampering", "A nuclei template does more than its profile's class allows"): (
        ("in five sets, one per profile", "the build's screen (`containers/nuclei/screen/`, on nuclei's own YAML reader)",
         "runs the picked templates of one set, whose hash the approval binds, with no other nuclei flag, and lets no value a template extracted out but a version number",
         # gate.rego nuclei_exploit runs exploit class work of nuclei on its own signature alone.
         "`default-logins`, which signs in, and `file-read` and `kev-verify`, which read a file of the target's server, are exploit class, and "
         "each runs only on its own signed approval at every level, whatever effects the scope names"),
        ("Built and tested",),
        {"tests/test_nuclei_folder.py": ("test_the_wrapper_refuses_any_other_flag_or_value",
                                         "test_a_template_that_would_follow_a_redirect_anywhere_is_held_to_the_targets_own_host",
                                         "test_the_screen_is_a_go_program_on_nucleis_yaml_reader_whose_tests_the_go_job_runs")}),
    ("Spoofing", "A detect template names a product that is not there"): (
        ("send only the agent table's rows that name a platform or read its version",
         "reports only a 200 holding its own product's word and a non-empty version"),
        ("Built and tested; the rebuilt image has not run them",
         "reports an empty version ([known-gaps.md](engineering/known-gaps.md))"),
        {"tests/test_nuclei_templates.py": ("test_no_knight_template_reports_on_grafana_8_2_6_or_8_2_7",
                                            "test_no_knight_template_reports_on_a_reply_of_a_supports_rows_shape")}),
    ("Information disclosure", "A deliberately vulnerable lab target reaches outside the lab"): (
        ("on the lab's internal network alone, with no host port", "a dollar sign in any string",
         "a secret word beyond the lab's fixed test credentials"),
        ("Built and tested",),
        {"tests/test_lab.py": ("test_the_infra_services_sit_on_the_internal_lab_network_alone_with_the_lab_hardening",),
         "tests/test_check_repo_sensors.py": (
             "test_a_dollar_sign_in_any_string_of_a_lab_service_fails",
             "test_a_lab_environment_name_or_value_with_a_secret_word_fails_unless_it_is_a_named_lab_credential")}),
}


def test_the_threat_model_holds_the_infra_lanes_guards_and_the_tests_it_names_exist():
    """docs/threat-model.md's lane container table holds the guards the pull request's
    nuclei half built, each phrase in its own cell, and the tested cell names exactly the tests listed here, each
    defined where the row says."""
    text = (ROOT / "docs" / "threat-model.md").read_text(encoding="utf-8")
    section = text.split("\n### 4.5 Lane containers\n", 1)[1].split("\n### ", 1)[0]
    for (stride, threat_start), (controls, statuses, tests) in INFRA_THREATS.items():
        rows = [line for line in section.splitlines() if line.startswith(f"| {stride} | {threat_start}")]
        assert len(rows) == 1, threat_start
        cells = [cell.strip() for cell in rows[0].strip().strip("|").split(" | ")]
        assert len(cells) == 5, rows[0]
        _, _, control, status, tested = cells
        for phrase in controls:
            assert phrase in control, (threat_start, phrase)
        for phrase in statuses:
            assert phrase in status, (threat_start, phrase)
        named = {name for names in tests.values() for name in names}
        assert set(re.findall(r"`(test_\w+)`", tested)) == named, (threat_start, tested)
        for path, names in tests.items():
            source = (ROOT / path).read_text(encoding="utf-8")
            assert f"`{path}`" in tested, (threat_start, path)
            for name in names:
                assert f"\ndef {name}(" in source, (threat_start, name)


def test_the_emulate_pages_say_what_the_screen_reads_and_what_an_import_keeps():
    """The config said a file that clears logs cannot sit under an allowed name, the page said Knight
    scores an import's steps, and no page said the whole Caldera reply is kept or that the listed tests write in /tmp."""
    from knight import emulate_screen

    root = Path(__file__).resolve().parents[1]
    page = (root / "docs" / "tools" / "emulate.md").read_text(encoding="utf-8")
    table = " ".join((root / "config" / "emulate-techniques.yaml").read_text(encoding="utf-8").replace("\n#", " ").split())
    rows = [line for line in (root / "docs/engineering/known-gaps.md").read_text(encoding="utf-8").splitlines() if line.startswith("| ")]
    [screening] = [r for r in rows if r.startswith("| Emulation technique screening |")]
    [reply] = [r for r in rows if r.startswith("| A Caldera import keeps the whole reply")]
    assert "clears logs cannot sit" not in table and "a person reads those before the test is allowed" in table
    assert "scores those steps in the Joust alongside its own" not in page and "The Joust gives those steps no verdict." in page
    assert "`/tmp/T1082.txt` and `/tmp/T1087.001.txt`" in page and "kept sealed as evidence" in page
    for word, _ in emulate_screen.WATCHED_WORDS:
        assert f"`{word}`" in screening, word
    assert f"Of the floor's {len(emulate_screen.DENIED_TECHNIQUES)} technique ids" in screening and "a label its author chose" in screening
    assert "listed `never run` and refuses nothing" in screening
    assert "in base64" in reply and "can hold a password in a command" in reply


def test_every_page_that_calls_the_tool_containers_non_root_names_the_capture_container():
    # Failed before: each line below said every tool container is non-root, and the capture container is root inside.
    said = {"docs/what-runs-today.md": ("read-only root, non-root user, limits",),
            "docs/security-checklist.md": ("| Lane containers: non-root user",),
            "docs/architecture.md": ("lands as an ordinary user", "**Every lane container:** non-root user"),
            "docs/tools/README.md": ("Lane containers run as a non-root user",),
            "docs/grc.md": ("read-only root, non-root user", "a read-only root, a non-root user")}
    for page, phrases in said.items():
        lines = (ROOT / page).read_text(encoding="utf-8").splitlines()
        for phrase in phrases:
            found = [line for line in lines if phrase in line]
            assert found, (page, phrase)
            assert all("capture profile" in line and "root inside" in line for line in found), (page, phrase)
    guard = next(line for line in (ROOT / "docs/what-runs-today.md").read_text(encoding="utf-8").splitlines() if line.startswith("| Egress guard: every tool"))
    assert "but for the one capture profile" in guard and "with no guard" in guard
    row = next(line for line in (ROOT / "docs/SAFETY.md").read_text(encoding="utf-8").splitlines() if line.startswith("| `tshark.capture` |"))
    assert "as root inside its container" in row


def test_the_methodology_page_counts_each_shipped_profile_as_its_file_does():
    """The page's table of adversary profiles gives, for each file under actors/, how many
    techniques it holds and what becomes of them, counted here from the files, the reviewed list of Atomic tests and the
    table of rule set actor-1. Failed before: the page named no profile."""
    import yaml as _yaml

    from knight import actors
    from knight.rules import actor_1

    page = (ROOT / "docs" / "concepts" / "red-team-methodology.md").read_text(encoding="utf-8")
    rows = {cells[1].strip("`"): [int(c) for c in cells[2:8]] for line in page.splitlines()
            if line.startswith("> | `") and len(cells := [c.strip() for c in line.removeprefix("> ").split("|")]) == 9}
    listed = {f"{t['technique']}/{t['guid']}" for t in _yaml.safe_load((ROOT / "containers/invoke-atomic" / "allowlist.yaml").read_text(encoding="utf-8"))["tests"]}
    counted = {}
    for path in sorted((ROOT / "actors").glob("*.yaml")):
        actor = actors.load(path.stem, ROOT / "actors", formats=actors.FORMATS)[0]
        steps, never = actor["steps"], actor.get("not_run") or []
        scanned = [s for s in steps if s["lane"] == "scout" and s["technique"] == "T1046"]
        assert len(scanned) <= 1 and actor_1.ROWS["scout", "nmap"]["technique"] == "T1046"
        runs = [s for s in steps if s.get("test") in listed or s in scanned]
        start = [s for s in steps if s.get("substitute") == actors.START_STATE]
        other = [s for s in steps if actors.ATOMIC_REF.fullmatch(s.get("substitute", ""))]
        assert not [s for s in steps if s.get("substitute", "").startswith("process_check:")]  # none yet: the table has no column for one
        rest = len(steps) - len(runs) - len(start) - len(other)
        counted[path.stem] = [len(steps) + len(never), len(runs), len(start), len(other), rest, len(never)]
    assert rows == counted and len(counted) >= 3


def test_the_glossary_names_every_shipped_profile_and_what_can_stand_in_for_a_step():
    # Failed before: the row said that no rule set plans akira, which actor-1 does, and named no Cl0p.
    rows = {line.split("|")[1].strip(): line for line in (ROOT / "docs" / "glossary.md").read_text(encoding="utf-8").splitlines() if line.startswith("| ")}
    assert all(f"`{path.stem}`" in rows["Adversary profile"] for path in (ROOT / "actors").glob("*.yaml"))
    assert "no rule set plans it yet" not in rows["Adversary profile"]
    assert "Atomic test" in rows["Stand-in"] and "process check" in rows["Stand-in"] and "`start_state`" in rows["Assumed breach"]
    assert "`knight evidence record-check`" in rows["Process check"]


def test_who_decides_what_names_the_profiles_steps_and_the_person_behind_a_process_check():
    page = (ROOT / "docs" / "how-knight-decides.md").read_text(encoding="utf-8")
    table = {line.split("|")[1].strip(): [c.strip() for c in line.split("|")[2:5]] for line in page.splitlines() if line.startswith("| Wh")}
    assert table["Which steps of an adversary profile can run"][1] == "Yes" and "no model picks it" in table["Which steps of an adversary profile can run"][0]
    assert table["What a step aimed at people would have done"][1] == "Human"