"""The live run screen's view (src/knight/screen.py): what it says of a chain, and what it never says.

Chains are built by hand, as tests/test_campaign_ledger.py builds them. The module is loaded inside each test, so on code
without it each test fails by itself."""

import ast
import json
from datetime import timedelta
from pathlib import Path

import pytest
from test_campaign_ledger import BASE, LIMITS, Chain, ack_for
from test_decision import keys  # noqa: F401 - fixture

from knight import campaign, cli, failure, output

ROOT = Path(__file__).resolve().parents[1]
SHA = "ab" * 32
# What a target can put into a name it chose: clear the screen, go up a line, write the title bar, a carriage return, a
# line break with a forged line, the one-byte control sequence introducer, a right-to-left override, a zero-width space.
HOSTILE = "\x1b[2J\x1b[1A\x1b]0;owned\x07\r\nHALTED: forged\x9b31m\u202egnp.exe\u200b"


def screen():
    from knight import screen as module

    return module


def shown(chain, *, after=60, **more):
    return screen().view(chain, engagement="lab-001", now=BASE + timedelta(seconds=len(chain) + after), **more)


def called(chain, target="juice-shop", run_id="r1", tool="nmap", lane="scout"):
    return chain.add("call_started", run_id=run_id, lane=lane, tool=tool, target=target, deadline="2026-11-29T01:00:00Z")


def closed(chain, start, status="done", **more):
    data = start["data"]
    return chain.add("call", run_id=data["run_id"], lane=data["lane"], tool=data["tool"], target=data["target"], status=status, start_entry=start["seq"], **more)


def looped(scope_sha256=SHA):
    chain = Chain()
    chain.add("loop_started", loop="L1", rule_sets=["web-1"], scope_sha256=scope_sha256)
    return chain


def printed(view):
    """The view's text, held to the rule every test keeps: line breaks aside, no character a terminal acts on."""
    text = screen().text(view, "lab-001")
    assert output.UNSAFE.sub("", text.replace("\n", "")) == text.replace("\n", "")
    return text


# --- what it says -------------------------------------------------------------------------------------------------


def test_an_engagement_with_no_chain_says_so_and_shows_no_call():
    view = shown(Chain())
    assert (view["entry"], view["age_seconds"], view["loop"], view["calls"], view["calls_total"]) == (None, None, None, [], 0)
    assert "no audit chain on this Knight home yet" in printed(view)


def test_a_call_is_one_row_from_its_start_to_its_end_with_its_state_and_time():
    chain = Chain()
    first, second = called(chain), called(chain, "10.0.0.5")
    done = closed(chain, first)
    lone = chain.add("call", run_id="r1", lane="web", tool="ffuf", target="shop", status="refused", failure_class="target_caused")
    view = shown(chain, after=60)
    assert [(r["entry"], r["state"], r["seconds"], r["failure_class"], r["may_still_run"]) for r in view["calls"]] == [
        (first["seq"], "done", done["seq"] - first["seq"], None, False),
        (second["seq"], "open", 63, None, True),
        (lone["seq"], "refused", None, "target_caused", False)]
    assert (view["calls_total"], view["open_total"]) == (3, 1)
    text = printed(view)
    assert "calls: 3, of which 1 may still run; 3 listed" in text and "refused, target_caused" in text and "1m03s" in text


def test_a_call_whose_kill_was_not_confirmed_may_still_run():
    chain = Chain()
    closed(chain, called(chain), "failed", failure_class="tool", unstopped=True)
    row = shown(chain)["calls"][0]
    assert (row["state"], row["may_still_run"]) == ("failed", True)
    assert "  open (failed)  " in printed(shown(chain))


def test_a_start_a_halt_settled_with_no_closing_entry_is_no_outcome_and_not_open():
    chain = Chain()
    start = called(chain)
    start["data"]["daemon"] = {"id": "d1"}
    chain.add("slot_release", start_entry=start["seq"])
    row = shown(chain)["calls"][0]
    assert (row["state"], row["may_still_run"]) == ("no_outcome", False)


def test_an_open_call_is_never_pushed_off_the_screen_by_newer_ones():
    chain = Chain()
    old = called(chain, "still-running")
    for n in range(40):
        closed(chain, called(chain, f"h{n}"))
    view = shown(chain)
    rows = screen().ROWS
    assert len(view["calls"]) == rows and view["calls"][0]["entry"] == old["seq"] and view["calls"][-1]["target"] == "h39"
    assert (view["calls_total"], view["open_total"]) == (41, 1)
    for n in range(rows + 3):
        called(chain, f"open{n}")
    view = shown(chain)
    assert len(view["calls"]) == rows and all(r["may_still_run"] for r in view["calls"]) and view["open_total"] == rows + 4
    assert f"of which {rows + 4} may still run; {rows} listed" in printed(view)


def test_a_lookup_that_asked_twice_is_one_row_with_its_newest_state():
    chain = Chain()
    start = called(chain, None, lane="osint", tool="shodan")
    chain.add("osint_query", run_id="r1", status="done", start_entry=start["seq"])
    chain.add("osint_query", run_id="r1", status="failed", start_entry=start["seq"], failure_class="tool")
    view = shown(chain)
    assert [(r["state"], r["target"]) for r in view["calls"]] == [("failed", None)]


def test_the_loop_line_names_the_turn_its_step_and_the_calls_of_that_turn():
    chain = looped()
    chain.turn(1)
    assert (shown(chain)["loop"]["step"], shown(chain)["loop"]["state"]) == ("plan", "running")
    chain.reserve(1, 4, 600, 1000, step="run", bound="floor")
    mine, other = called(chain, run_id="L1.t1"), called(chain, run_id="by-hand")
    view = shown(chain)
    assert (view["loop"]["turn"], view["loop"]["rules"], view["loop"]["step"], view["loop"]["turns"]) == (1, "web-1", "run", 1)
    assert {r["entry"]: r["turn"] for r in view["calls"]} == {mine["seq"]: 1, other["seq"]: None}
    text = printed(view)
    assert "loop running by the chain, 1 turn; turn 1 of web-1 is at its run step" in text and "requests at least 1000" in text
    chain.reserve(1, 1, 60, 10, step="verify")
    assert shown(chain)["loop"]["step"] == "verify"
    chain.end(1)
    assert shown(chain)["loop"]["step"] is None


def test_the_figures_are_the_ledgers_own_beside_the_signed_limits():
    chain = looped()
    chain.turn(1)
    chain.reserve(1, 4, 600, 1000)
    spent = campaign.spent(chain)
    view = shown(chain, limits=LIMITS, scope_sha256=SHA)
    assert view["spent"] == {"turns": spent.turns, "calls": spent.calls, "seconds": 600, "requests": spent.requests, "requests_at_least": False}
    assert view["limits"] == {"turns": 3, "calls": 400, "seconds": 7200, "requests": 100000} and view["limits_why"] is None
    assert "spent by the loops: turns 1 of 3, calls 4 of 400, tool seconds 600 of 7200, requests 1000 of 100000; the open turn counts at what it reserved\n" in printed(view)
    chain.end(1)
    assert "what it reserved" not in printed(shown(chain)) and "calls 0" in printed(shown(chain))


def test_limits_of_another_scope_than_the_loops_are_never_shown():
    chain = looped()
    view = shown(chain, limits=LIMITS, scope_sha256="cd" * 32)
    assert (view["limits"], view["limits_why"]) == (None, "other_scope")
    assert "the loop started under another scope" in printed(view)
    assert shown(chain)["limits_why"] == "no_scope" and shown(chain, limits_why="no_campaign")["limits_why"] == "no_campaign"
    assert set(screen().LIMITS_WHY) == {"no_scope", "other_scope", "no_campaign"}


def test_a_stopped_loop_says_why_in_the_loops_own_words():
    chain = looped()
    chain.add("loop_stopped", loop="L1", reason="budget_spent", also=["no_progress", "x\x1b[2J"])
    view = shown(chain)
    assert (view["loop"]["state"], view["loop"]["stop"], view["loop"]["also"]) == ("stopped", "budget_spent", ["no_progress", "other"])
    text = printed(view)
    assert "budget_spent, and no_progress, other" in text and "end the loop" not in text


def test_every_stop_word_of_the_loop_is_known_to_the_screen():
    # A stop campaign.py gains under a STOP_ name is known here by itself; one it writes under another name is not.
    words = {getattr(campaign, n) for n in dir(campaign) if n.startswith("STOP_")} | set(campaign.GOAL_WORDS)
    assert screen().REASONS == words and {"halt", "budget_spent", "awaiting_signature", "supervisor_lost", "goal_withdrawn"} <= words


def test_ranks_that_waited_for_a_signature_are_named_by_their_plan():
    chain = looped()
    chain.turn(1)
    chain.add("plan", rules="web-1", scope_sha256=SHA, needs_signature=[9])
    newest = chain.add("plan", rules="web-1", scope_sha256=SHA, needs_signature=[5, 2, 2, "x", True])
    chain.add("plan", rules="web-1", scope_sha256="cd" * 32, needs_signature=[7])  # a plan under another scope is not the loop's
    view = shown(chain)
    assert view["waiting"] == [{"entry": newest["seq"], "rules": "web-1", "ranks": [2, 5]}]
    assert f"ranks 2, 5 of plan entry {newest['seq']} (web-1)" in printed(view)
    newest["data"]["needs_signature"] = list(range(1, 14))
    assert "8, 9, 10 and 3 more of plan" in printed(shown(chain))


def test_a_pause_is_shown_until_an_answer_the_key_proves(keys):  # noqa: F811
    chain = looped()
    pause = chain.add("injection_suspected", run_ids=["r1"], why=HOSTILE)
    said = {"entry": pause["seq"], "kind": "injection_suspected"}
    assert shown(chain, public_key=keys[1])["pauses"] == [said]
    ack_for(chain, pause, "r1", keys[0])
    assert shown(chain, public_key=keys[1])["pauses"] == []
    unread = shown(chain)
    assert (unread["pauses"], unread["answers_read"]) == ([said], False)
    assert "give --scope and --pub to leave out the ones already answered" in printed(unread)


def test_many_pauses_never_fill_the_screen():
    chain = looped()
    for n in range(30):
        chain.add("injection_suspected", run_ids=[f"r{n}"])
    view = shown(chain)
    text = printed(view)
    assert len(view["pauses"]) == 30 and text.count("PAUSED by entry") == screen().PAUSES
    assert f"and {30 - screen().PAUSES} older pauses" in text


def test_a_halt_and_a_close_are_said_first():
    chain = Chain()
    chain.add("engagement_closed")
    text = printed(shown(chain, halted=True)).splitlines()
    assert text[0].startswith("HALTED:") and text[1].startswith("closed:")


def test_with_more_open_calls_than_rows_the_oldest_and_the_newest_are_listed_and_the_rest_said():
    # The newest alone were listed, and a call that is stuck is an old one.
    chain = Chain()
    opened = [called(chain, f"h{n}")["seq"] for n in range(20)]
    view = shown(chain)
    assert [r["entry"] for r in view["calls"]] == [*opened[:6], *opened[-6:]] and view["oldest_open"] == opened[0]
    assert f"NOT LISTED: 8 more may still run; the oldest is entry {opened[0]}" in printed(view)
    small = screen().text(view, "lab-001", size=(80, 14))
    assert f"  {opened[0]}  " in small and "NOT LISTED: " in small and "of which 20 may still run" in small


SIZES = [(80, 24), (100, 30), (120, 40), (200, 60), (80, 10), (40, 12), (20, 5), (80, 2), (10, 1)]


@pytest.mark.parametrize("size", SIZES, ids=lambda s: f"{s[0]}x{s[1]}")
def test_a_halt_is_the_first_line_of_any_window_and_the_view_never_outgrows_it(size):
    # In 80 by 24 the view filled 32 lines, and the terminal kept the last ones, so the halt's line scrolled away.
    chain = looped()
    chain.add("engagement_closed")
    chain.add("plan", rules="web-1", scope_sha256=SHA, needs_signature=list(range(1, 40)))
    chain.turn(1)
    for n in range(6):
        chain.add("injection_suspected", run_ids=[f"p{n}"])
    for n in range(20):
        called(chain, f"\u6f22\x1b[2J{n}-a-very-long-host-name-of-a-client.example.test" * 3, run_id="L1.t1", tool="a-tool-of-a-long-name", lane="a-long-lane")
    text = screen().text(shown(chain, halted=True), "lab-001", slow=7.0, size=size)
    lines = text.splitlines()
    assert text.endswith("\n") and len(lines) <= max(1, size[1] - 1) and max(map(len, lines)) <= max(size[0], screen().NARROWEST)
    assert lines[0].startswith("HALTED: no new call") and text.isascii()
    if size[1] >= 24 and size[0] >= 80:
        assert "PAUSED by entry" in text and "knight halt lab-001 --reason WHY" in text and "of which 20 may still run" in text and "NOT LISTED: " in text
        assert sum(line.startswith("   ") or line[2:3].isdigit() for line in lines) >= screen().LEAST_ROWS


def test_a_window_with_room_shows_the_same_words_and_a_small_one_says_it_is_too_small():
    chain = looped()
    chain.turn(1)
    called(chain, run_id="L1.t1")
    view = shown(chain, halted=True)
    whole, wide = screen().text(view, "lab-001"), screen().text(view, "lab-001", size=(200, 60))
    assert whole == wide and "too small" not in whole
    small = screen().text(view, "lab-001", size=(60, 7))
    assert small.splitlines()[0].startswith("HALTED") and "this window is too small for the whole view" in small and "knight halt lab-001" in small


def test_a_letter_outside_plain_ascii_prints_as_its_code():
    # A wide letter breaks the column, and one read from right to left can trade places with the time.
    chain = Chain()
    for name in ("\u6f22\u5b57.example", "\u05d0\u05d1.example", "p\u0430ypal.example", "\U0001f600"):
        called(chain, name, tool="t\u00e9")
    text = printed(shown(chain))
    assert text.isascii() and "\\u6f22\\u5b57.example" in text and "\\u05d0\\u05d1.example" in text and "p\\u0430ypal.example" in text and "\\U0001f600" in text and "t\\xe9" in text


# --- what it never says -------------------------------------------------------------------------------------------


def test_a_target_name_holding_terminal_escapes_prints_inert():
    chain = Chain()
    called(chain, HOSTILE)
    text = printed(shown(chain))
    assert "\\x1b[2J\\x1b[1A\\x1b]0;owned" in text and "\x1b" not in text and "\r" not in text
    assert not [line for line in text.splitlines() if line.startswith("HALTED")]
    assert len(text.splitlines()) == len(printed(shown(Chain([*chain[:-1], {**chain[-1], "data": {**chain[-1]["data"], "target": "plain"}}]))).splitlines())


def test_a_long_name_is_cut_after_it_is_escaped_and_the_columns_hold():
    chain = Chain()
    called(chain, "\x1b" * 500, tool="t" * 500, lane="l" * 500)
    called(chain, "short")
    head, long, short = printed(shown(chain)).splitlines()[3:6]
    at = head.index("target")
    assert long[at:].startswith("\\x1b\\x1b") and long.endswith("...") and len(long) == at + screen().TARGET_WIDTH and short[at:] == "short"


def planted():
    """A chain whose every free text holds a canary of its own beside the hostile characters: by the field's name."""
    def bait(name):
        return f"{HOSTILE}canary-{name}"

    chain = looped()
    chain.add("loop_turn", loop="L1", turn=1, rules=bait("rules"), run_id="L1.t1", note=bait("note"))
    start = called(chain, bait("target"), "L1.t1", bait("tool"), bait("lane"))
    start["data"].update(address=bait("address"), call_id=bait("call_id"), source={"reason": bait("source")})
    closed(chain, start, bait("status"), failure_class=bait("class"), reasons=[bait("reason")], reason_code=bait("code"), record=bait("record"),
           args_sha256=bait("args"), evidence_sha256=bait("evidence"), attack_ids=[bait("attack")], cleanup=bait("cleanup"))
    chain.add("joust_verdict", status="invisible", target=bait("joust"))
    chain.add("halt", reason=bait("halt"), by=bait("by"))
    chain.add("injection_suspected", run_ids=["L1.t1"], why=bait("why"))
    chain.add("loop_stopped", loop="L1", reason=bait("stop"), also=[bait("also")])
    return chain


def test_the_canary_only_the_names_of_a_call_reach_the_screen_and_each_is_inert():
    view = shown(planted())
    seen = json.dumps(view)
    held = {name for name in ("rules", "target", "tool", "lane", "note", "address", "call_id", "source", "status", "class", "reason", "code", "record", "args",
                              "evidence", "attack", "cleanup", "joust", "halt", "by", "why", "stop", "also") if f"canary-{name}" in seen}
    assert held == {"rules", "target", "tool", "lane"}
    text = printed(view)
    assert not [line for line in text.splitlines() if line.startswith("HALTED")] and "\x1b" not in seen
    row = view["calls"][0]
    assert (row["state"], row["failure_class"], view["loop"]["stop"], view["loop"]["also"]) == ("other", "other", "other", ["other"])


def test_the_view_holds_no_joust_verdict_no_gate_answer_and_no_refusal_text():
    chain = Chain()
    chain.add("call", run_id="r1", lane="web", tool="ffuf", target="shop", status="refused", failure_class="policy", reasons=["the gate said no"], decoy=True)
    before = shown(chain, after=60)
    assert "the gate said no" not in json.dumps(before)
    chain.add("joust_verdict", status="invisible", call_entry=0)
    after = shown(chain, after=59)
    assert {**after, "entry": None, "age_seconds": None} == {**before, "entry": None, "age_seconds": None}


def test_the_streamed_view_holds_no_target_and_no_engagement_and_a_target_keeps_its_number():
    chain = Chain()
    for name in ("client-a.example", "client-b.example", "client-a.example"):
        called(chain, name)
    view = screen().streamed(shown(chain), chain, cli._alias)
    assert [r["target"] for r in view["calls"]] == ["target 1", "target 2", "target 1"]
    for said in (json.dumps(view), screen().text(view)):
        assert "client" not in said and "lab-001" not in said and cli._alias("lab-001") in said
    assert "knight halt ENGAGEMENT --reason WHY" in screen().text(view)
    for n in range(30):
        called(chain, f"later{n}")
    assert screen().streamed(shown(chain), chain, cli._alias)["calls"][-1]["target"] == "target 32"


def test_a_view_is_plain_json_and_every_state_is_one_the_run_loop_writes():
    module = screen()
    for status in module.STATES:
        chain = Chain()
        closed(chain, called(chain), status)
        view = shown(chain)
        assert view["calls"][0]["state"] == status and json.loads(json.dumps(view, allow_nan=False)) == view
    assert set(failure.NAMES).isdisjoint({module.OTHER}) and module.OTHER not in module.STATES


# --- what it is held to ------------------------------------------------------------------------------------------


def test_an_entry_the_ledger_cannot_count_raises_its_error():
    chain = looped()
    chain.reserve(1, 1, 1, 1)
    with pytest.raises(campaign.CampaignError):
        shown(chain)


PLANNERS = ("advisor", "plan", "rules", "campaign", "dispatch", "decision", "estimate", "gate", "run", "verifier", "graph", "consult")


def test_no_planning_module_imports_the_screen():
    # What a person sees steers nothing. cli.py is the one module that loads it.
    source = ROOT / "src" / "knight"
    assert (source / "screen.py").is_file()
    found = set()
    for path in sorted(source.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom):
                named = {(node.module or "").split(".")[-1], *(a.name for a in node.names)}
            elif isinstance(node, ast.Import):
                named = {a.name.split(".")[-1] for a in node.names}
            else:
                continue
            if "screen" in named:
                found.add(path.relative_to(source).as_posix())
    assert found <= {"cli.py"} and all((source / f"{m}.py").is_file() or (source / m).is_dir() for m in PLANNERS)


def test_the_screen_loads_no_module_that_plans_runs_or_opens_a_record():
    tree = ast.parse((ROOT / "src" / "knight" / "screen.py").read_text(encoding="utf-8"))
    named = {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and (n.module or "").startswith("knight") for a in n.names}
    assert named == {"audit", "campaign", "failure", "terminal"}
    # It opens nothing, prints nothing and reads no chain by itself: the caller hands it the entries.
    used = {n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "") for n in ast.walk(tree) if isinstance(n, ast.Call)}
    assert not used & {"open", "print", "read", "entries", "read_text", "read_bytes", "write_text", "write_bytes", "append_signed", "halt", "Popen", "system"}
    of_audit = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "audit"}
    assert of_audit == {"CALL_STARTED", "open_starts", "closed_entry"}


@pytest.mark.parametrize("halted", [True, False], ids=["halted", "running"])
@pytest.mark.parametrize(("width", "calls"), [(80, 20), (60, 20), (120, 20), (50, 1)])
def test_no_window_shows_a_call_row_without_the_command_that_stops_everything(width, calls, halted):
    # What stands and how to stop it outrank the rows. Three planted faults passed before this test: one kept the rows and
    # dropped the command, one did so only while nothing was halted, one showed neither at two heights in between. At 50
    # letters the command wraps, and a row came back into the lines it had left.
    chain = looped()
    chain.turn(1)
    for n in range(calls):
        called(chain, f"host-{n}.example.test", run_id="L1.t1")
    view, both = shown(chain, halted=halted), []
    for height in range(1, 40):
        text = screen().text(view, "lab-001", size=(width, height))
        rows = any(line.split()[:2] == ["entry", "turn"] for line in text.splitlines())
        command = "knight halt lab-001 --reason WHY" in " ".join(text.split())
        assert command or not rows, (height, text)
        both.append((command, rows))
    # Once the command is there it stays at every greater height, and some small window has it and no row.
    commands = [command for command, _ in both]
    assert commands == sorted(commands) and (True, False) in both and (True, True) in both


@pytest.mark.parametrize("width", [35, 45, 60])
def test_a_narrow_window_says_every_word_about_the_calls(width):
    # The two lines above the rows were cut at the window's edge, where every other line is wrapped: "may still ru".
    chain = looped()
    chain.turn(1)
    for n in range(20):
        called(chain, f"host-{n}.example.test", run_id="L1.t1")
    view = shown(chain)
    text = screen().text(view, "lab-001", size=(width, 60))
    said = " ".join(text.split())
    assert "calls: 20, of which 20 may still run; 12 listed, the newest last" in said
    assert f"NOT LISTED: 8 more may still run; the oldest is entry {view['oldest_open']}" in said
    assert max(map(len, text.splitlines())) <= width


@pytest.mark.parametrize("halted", [True, False], ids=["halted", "running"])
@pytest.mark.parametrize("engagement", ["lab-001", "agent-0123456789ab-a-long-engagement-name"])
@pytest.mark.parametrize("calls", [0, 1, 20])
def test_the_halt_command_stands_whole_in_every_window_that_can_hold_it(calls, engagement, halted):
    # Before, the lines that count the calls outranked it, so it went from every small window, and wrapping those lines cost
    # it 162 more. The smallest window drawn for is 20 wide and just high enough for the command, the halt's first line and
    # the cursor's: 20 by 4 for lab-001, 20 by 3 while nothing is halted.
    module, chain, command = screen(), looped(), f"knight halt {engagement} --reason WHY"
    chain.add("engagement_closed")
    chain.turn(1)
    for n in range(calls):
        called(chain, f"host-{n}.example.test", run_id="L1.t1")
    view = {**shown(chain, halted=halted), "engagement": engagement}
    for width in (module.NARROWEST, 21, 30, 35, 50, 52, 80, 120):
        least = len(module._wrapped(command, width)) + halted + 1
        if width == module.NARROWEST and engagement == "lab-001":
            assert least == (4 if halted else 3)
        for height in range(1, 40):
            lines = module.text(view, engagement, size=(width, height)).splitlines()
            assert len(lines) <= max(1, height - 1) and max(map(len, lines)) <= width
            assert not halted or lines[0].startswith("HALTED: no new call")
            if height >= least:
                assert "".join(command.split()) in "".join("".join(lines).split()), (width, height, lines)


def test_the_window_that_lost_the_halt_command_to_two_wrapped_lines_holds_it():
    # A window of 50 by 7, one call, a halt.
    chain = looped()
    called(chain, "host-0.example.test")
    text = screen().text(shown(chain, halted=True), "lab-001", size=(50, 7))
    assert "knight halt lab-001 --reason WHY" in " ".join(text.split()) and "calls: 1, of which 1 may still run" in text


@pytest.mark.parametrize("halted", [True, False], ids=["halted", "running"])
@pytest.mark.parametrize("width", [35, 60, 80, 120])
def test_what_stands_goes_after_the_rows_and_no_row_takes_its_lines(width, halted):
    chain = looped()
    chain.add("engagement_closed")
    chain.turn(1)
    for n in range(20):
        called(chain, f"host-{n}.example.test", run_id="L1.t1")
    view, seen = shown(chain, halted=halted), []
    for height in range(1, 40):
        text = screen().text(view, "lab-001", size=(width, height))
        said = " ".join(text.split())
        stands = all(words in said for words in ("closed: this engagement", "chain entry", "by the chain, 1 turn"))
        rows = any(line.split()[:2] == ["entry", "turn"] for line in text.splitlines())
        assert stands or not rows, (height, text)
        seen.append((stands, rows))
    # All of it stands in a window with room for it, the count of the calls and no row.
    assert (True, False) in seen
    if width >= 80:  # one line each: closed, the chain, the loop, too small, two for the calls, the command
        assert seen[7 + halted][0]
