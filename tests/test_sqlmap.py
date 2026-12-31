"""Knight's wrapper around sqlmap (containers/sqlmap/scan.py): the one command it builds, what it refuses, and what it says of how a run
ended. sqlmap is not in the repository, so a stand-in program takes its place; the in-image proof is the image's own."""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from knight import profile, tools

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "containers" / "sqlmap"
CALL = {"--address": "192.0.2.10", "--host": "shop.lab.test", "--port": "8080", "--scheme": "http", "--page": "/item?id=1", "--level": "1",
        "--risk": "1", "--rate": "4", "--request-seconds": "20", "--timeout": "3600"}
# Every switch the command may hold. One that is not here reads, writes, runs or sends something no one signed.
ALLOWED = {"--batch", "--url", "--host", "--user-agent", "--level", "--risk", "--delay", "--threads", "--retries", "--timeout", "--ignore-redirects",
           "--ignore-proxy", "--ignore-stdin", "--skip-waf", "--answers", "--param-filter", "--drop-set-cookie", "--disable-coloring", "--flush-session", "--output-dir"}


@pytest.fixture
def scan():
    spec = importlib.util.spec_from_file_location("sqlmap_scan", FOLDER / "scan.py")
    module = importlib.util.module_from_spec(spec)
    # Bytecode left in a build folder would keep the folder from being hashed and built.
    before, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = before
    return module


def argv(**changes):
    return [word for pair in {**CALL, **{f"--{k.replace('_', '-')}": v for k, v in changes.items()}}.items() for word in pair]


def command(scan, **changes):
    return scan.command(scan.parse_args(argv(**changes)))


def test_the_command_is_a_detection_run_at_the_approved_address_and_nothing_else(scan):
    words = command(scan)
    assert words[:3] == [sys.executable, "-B", scan.SQLMAP]
    switches = dict(word.partition("=")[::2] for word in words[3:])
    assert set(switches) == ALLOWED
    assert switches["--url"] == "http://192.0.2.10:8080/item?id=1" and switches["--host"] == "shop.lab.test:8080"
    # One request at a time, the pause of the scope's rate before each, none sent twice and no redirect followed.
    assert (switches["--delay"], switches["--threads"], switches["--retries"]) == ("0.25", "1", "0") and "--ignore-redirects" in words


# sqlmap 1.10.12's own questions whose default is yes and would do more than was signed, as its source asks them (lib/controller/checks.py,
# lib/request/connect.py and redirecthandler.py, lib/core/target.py), and its two that send something to a stranger.
QUESTIONS = (
    "for the remaining tests, do you want to include all tests for 'MySQL' extending provided level (1) and risk (1) values? [Y/n]",
    "got a refresh intent (redirect like response common to login pages) to '/other'. Do you want to apply it from now on? [Y/n]",
    "got a 302 redirect to 'http://shop.lab.test/login'. Do you want to follow? [Y/n]",
    "you have not declared cookie(s), while server wants to set its own ('sid=1'). Do you want to use those [Y/n]",
    "do you want sqlmap to try to automatically bypass the WAF/IPS during the run (e.g. by using a non-scanner User-Agent and tamper script(s))? [Y/n]",
    "do you want to try URI injections in the target URL itself? [Y/n/q]",
    "do you want sqlmap to use a public out-of-band service (interactsh/webhook.site) for blind XXE? [y/N]",
    "do you want to automatically create a new (anonymized) issue with the unhandled exception information at the official Github repository? [y/N]",
)
# Questions it must still answer by its default, or the run would stop or do more.
LEFT = (
    "it looks like the back-end DBMS is 'MySQL'. Do you want to skip test payloads specific for other DBMSes? [Y/n]",
    "are you sure that you want to continue with further target testing? [Y/n]",
    "GET parameter 'id' is vulnerable. Do you want to keep testing the others (if any)? [y/N]",
)


def answered(answers, question):
    """What sqlmap's readInput makes of --answers for a question: the answer of the last item whose words stand in it, or None."""
    said = None
    for item in answers.split(","):
        words, equals, answer = item.partition("=")
        assert equals and answer, item  # an item with no answer would be read as one for every question
        if words.strip().lower() in question.lower():
            said = answer
    return said


def test_no_question_takes_a_run_past_what_was_signed(scan):
    # Failed before: --batch answered yes, so a call signed for risk 1 ran the payloads of risk 3 once an error named a database.
    [answers] = [w.partition("=")[2] for w in command(scan) if w.startswith("--answers=")]
    assert [answered(answers, q) for q in QUESTIONS] == ["N"] * len(QUESTIONS) and len(scan.NO) == len(QUESTIONS)
    assert [answered(answers, q) for q in LEFT] == [None] * len(LEFT)


@pytest.mark.parametrize("level", ["1", "2", "3"])
def test_payloads_go_into_the_named_query_alone_at_every_level(scan, level):
    # Failed before: at level 2 sqlmap tries a cookie, and at level 3 the User-Agent and the Referer.
    words = command(scan, level=level)
    assert "--param-filter=GET" in words and "--drop-set-cookie" in words


@pytest.mark.parametrize("rate, delay", [("1", 1.0), ("3", 0.334), ("50", 0.02), ("0.5", 2.0)])
def test_the_pause_is_never_shorter_than_the_rate_allows(scan, rate, delay):
    [word] = [w for w in command(scan, rate=rate) if w.startswith("--delay=")]
    assert float(word.partition("=")[2]) == delay >= 1 / float(rate)


def test_an_ipv6_address_and_the_plain_port_are_written_as_a_url_has_them(scan):
    words = command(scan, address="2001:db8::17", host="2001:db8::17", port="80")
    assert "--url=http://[2001:db8::17]:80/item?id=1" in words and "--host=[2001:db8::17]" in words


@pytest.mark.parametrize("change", [
    {"page": "/item"}, {"page": "/item?"}, {"page": "/item?id"}, {"page": "//evil.example.com/?id=1"}, {"page": "/a/../b?id=1"}, {"page": "http://evil.example.com/?id=1"},
    {"page": "/item?id=1 --dump"}, {"page": "/item?id=1*"}, {"scheme": "https"}, {"risk": "4"}, {"level": "4"}, {"rate": "0"}, {"rate": "inf"}, {"port": "0"},
    {"address": "shop.lab.test"}, {"host": "a b"}, {"host": "-x"}, {"request_seconds": "31"},
], ids=str)
def test_a_value_off_its_form_is_refused_before_sqlmap_starts(scan, monkeypatch, change):
    monkeypatch.setattr(scan.subprocess, "run", lambda *a, **k: pytest.fail("sqlmap was started"))
    with pytest.raises(SystemExit) as stop:
        scan.main(argv(**change))
    assert stop.value.code == 2


def test_a_switch_of_sqlmaps_own_is_no_flag_of_the_wrapper(scan):
    for word in ("--dump", "--os-shell", "--eval=1", "--file-read=/etc/passwd", "--tor", "--url=http://203.0.113.9/"):
        with pytest.raises(SystemExit) as stop:
            scan.parse_args([*argv(), word])
        assert stop.value.code == 2


def stand_in(scan, monkeypatch, tmp_path, body):
    """A program in sqlmap's place that runs `body`, in a folder of the test's own."""
    program = tmp_path / "sqlmap.py"
    program.write_text(body)
    monkeypatch.setattr(scan, "SQLMAP", str(program))
    real = scan.subprocess.run
    monkeypatch.setattr(scan.subprocess, "run", lambda *a, **k: real(*a, **{**k, "cwd": str(tmp_path)}))


def test_the_output_goes_out_as_it_came_with_one_last_line_of_knights_own(scan, monkeypatch, tmp_path, capfd):
    stand_in(scan, monkeypatch, tmp_path, "import sys\nprint('[INFO] GET parameter id is vulnerable')\nprint('noise', file=sys.stderr)\n")
    assert scan.main(argv()) == 0
    said = capfd.readouterr()
    assert said.out == f"[INFO] GET parameter id is vulnerable\n\n{scan.ENDED}\n" and said.err == ""


def test_a_run_whose_target_never_answered_does_not_read_as_a_whole_one(scan, monkeypatch, tmp_path, capfd):
    # sqlmap catches the error itself and ends in 0, so the last line may not say that the run was whole.
    stand_in(scan, monkeypatch, tmp_path, "print('[CRITICAL] unable to connect to the target URL')\n")
    assert scan.main(argv()) == 0
    out = capfd.readouterr().out
    assert out.endswith(f"{scan.ENDED}\n") and "read above whether the target answered" in scan.ENDED


def test_sqlmap_gets_no_input_and_none_of_the_callers_settings(scan, monkeypatch, tmp_path, capfd):
    # sqlmap asks whether to report its own crash to its maker, --batch does not answer it, and an empty input reads as no.
    monkeypatch.setenv("HTTPS_PROXY", "http://203.0.113.9:8080")
    monkeypatch.setenv("SQLMAP_UNSAFE_EVAL", "1")
    stand_in(scan, monkeypatch, tmp_path, "import json, os, sys\nprint(json.dumps([sys.stdin.read(), sorted(os.environ)]))\n")
    assert scan.main(argv()) == 0
    read, names = json.loads(capfd.readouterr().out.splitlines()[0])
    assert read == "" and set(names) - {"LC_CTYPE", "__CF_USER_TEXT_ENCODING"} == set(scan.ENVIRONMENT)


def test_a_run_the_clock_cuts_keeps_what_it_printed_and_says_that_it_is_not_whole(scan, monkeypatch, tmp_path, capfd):
    stand_in(scan, monkeypatch, tmp_path, "import time\nprint('[INFO] first line', flush=True)\ntime.sleep(60)\n")
    monkeypatch.setattr(scan, "MARGIN", 3597)
    assert scan.main(argv()) == 0
    out = capfd.readouterr().out
    assert out.startswith("[INFO] first line\n") and out.endswith(f"{scan.CUT}\n") and scan.ENDED not in out and "INCOMPLETE" in scan.CUT


def test_a_run_that_stops_with_an_error_fails_the_call(scan, monkeypatch, tmp_path, capfd):
    stand_in(scan, monkeypatch, tmp_path, "print('[CRITICAL] unhandled')\nraise SystemExit(255)\n")
    assert scan.main(argv()) == scan.STOPPED
    said = capfd.readouterr()
    assert said.out == "[CRITICAL] unhandled\n" and "stopped with exit 255" in said.err


def test_the_three_profiles_are_signed_attacks_whose_output_nothing_reads():
    entry = tools.catalog()["sqlmap"]
    for risk in (1, 2, 3):
        name = f"detect-risk{risk}"
        data = profile.load("web", "sqlmap", catalog_profile=name).data
        words = data["argv_by_profile"]["http"]
        assert words[words.index("--risk") + 1] == str(risk)
        assert (entry["profiles"][name], entry["profile_never_auto"][name], data["class"]) == ("exploit", ["data_change"], "exploit")
        assert data["parser"] == "kept_output_v1" and name in entry["single_port"] and name not in entry["planned_profiles"]


def test_the_build_fetches_one_file_by_its_sum_and_the_page_says_who_builds_it():
    [one] = json.loads((FOLDER / "tool.lock").read_text())["artifacts"]
    text = (FOLDER / "Dockerfile").read_text()
    assert [line for line in text.splitlines() if line.startswith("ADD ")] == [f"ADD --checksum=sha256:{one['sha256']} {one['url']} /tmp/sqlmap.tar.gz"]
    assert all("--network=none" in line for line in text.splitlines() if line.startswith("RUN "))
    readme = (FOLDER / "README.md").read_text()
    assert "Knight ships neither sqlmap nor this image" in readme and "a question for counsel, and it is open" in readme
