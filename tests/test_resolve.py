"""containers/dnsx/resolve.py: what dnsx may ask through it, and what of its answer leaves the container. The program and the way
out are played here; the real ones run in tests/live/test_dnsx_live.py."""

import json
import socket
import sys
import threading
from pathlib import Path

import dns.flags
import dns.message
import dns.rcode
import pytest
import yaml

import imagescript
from dnsanswer import answer
from knight import dnsnames

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "containers/dnsx/resolve.py"
NAME = "www.example.com"
GIVEN = {"--name": NAME, "--resolver": "cloudflare", "--proxy": "http://127.0.0.1:9488", "--trust": "/knight/egress/trust.pem"}


@pytest.fixture
def mod(monkeypatch):
    made = imagescript.load(SCRIPT)
    monkeypatch.setattr(made.ssl, "create_default_context", lambda cafile: cafile)
    return made


def test_loading_the_script_leaves_nothing_in_its_build_folder(monkeypatch, request):
    """Failed before its fix: Python kept its compiled copy there, Knight refuses such a folder, and each chain recorded after it in
    the same process was another one."""
    monkeypatch.setattr(sys, "dont_write_bytecode", False)
    request.getfixturevalue("mod")
    assert not (SCRIPT.parent / "__pycache__").exists()


def argv(**changes):
    return [word for flag, value in {**GIVEN, **{f"--{k}": v for k, v in changes.items()}}.items() for word in (flag, value)]


@pytest.fixture
def mouth(mod, monkeypatch):
    """The mouth with a way out that writes down each path it is asked for and gives what a test put there."""
    made = mod.Mouth(mod.parse(argv()))
    made.asked, made.gives = [], {}
    monkeypatch.setattr(made, "fetch", lambda question: (made.asked.append(mod.path(question)), made.gives.get(mod.path(question)))[1])
    return made


def packet(name=NAME, kind="A", **more):
    return dns.message.make_query(name, kind, use_edns=True, payload=4096, **more).to_wire()


def test_the_wrapper_writes_the_very_questions_the_proxy_lets_through(mod):
    assert mod.below(NAME) == dnsnames.below(NAME)
    assert tuple(mod.path(mod.asked(name, kind)) for name in (NAME, mod.below(NAME)) for kind in mod.KINDS) == dnsnames.questions(NAME)


def test_its_resolvers_are_the_catalogs():
    row = yaml.safe_load((ROOT / "catalog/tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]["dnsx"]["osint"]
    made = imagescript.load(SCRIPT)
    assert {row["asks"][name]: held["hosts"][0] for name, held in row["services"].items()} == made.RESOLVERS


def test_a_listed_question_is_asked_once_and_answered_under_each_askers_own_number(mouth):
    first = dnsnames.questions(NAME)[0]
    mouth.gives[first] = answer(NAME, "A", (NAME, "A", "192.0.2.10"))
    for query in (packet(), packet(), packet("WWW.Example.COM")):
        got = dns.message.from_wire(mouth.answer(query))
        assert got.id == dns.message.from_wire(query).id and got.answer[0][0].address == "192.0.2.10"
    assert mouth.asked == [first]


def test_a_question_nobody_wrote_beforehand_is_refused_and_never_asked(mouth):
    for query in (packet("made-up.example.com"), packet(kind="TXT"), packet(kind="CNAME"), packet("example.com"), packet("secret." + NAME)):
        assert dns.message.from_wire(mouth.answer(query)).rcode() == dns.rcode.REFUSED
    assert mouth.asked == []


def test_a_lost_answer_is_a_failure_and_not_a_missing_name(mouth):
    assert dns.message.from_wire(mouth.answer(packet())).rcode() == dns.rcode.SERVFAIL
    mouth.answer(packet())
    assert len(mouth.asked) == 1


@pytest.mark.parametrize("bad", [b"", b"\0" * 12, packet()[:20], packet()[:5] + b"\2" + packet()[6:], b"\0\0\x80\0" + packet()[4:], packet()[:12] + b"\xc0\x0c\0\1\0\1"],
                         ids=["empty", "no question", "cut", "a label too short", "an answer", "a pointer"])
def test_a_packet_that_is_no_plain_question_gets_no_answer(mouth, bad):
    assert mouth.answer(bad) is None and mouth.asked == []


def test_an_answer_too_long_for_a_packet_comes_whole_over_tcp(mod, mouth):
    many = answer(NAME, "A", *[(NAME, "A", f"192.0.2.{n}") for n in range(1, 255)], *[(NAME, "A", f"198.51.100.{n}") for n in range(1, 60)])
    assert len(many) > mod.UDP_MAX
    mouth.gives[dnsnames.questions(NAME)[0]] = many
    udp, tcp = mod.listen(mouth)
    for server in (udp, tcp):
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    try:
        assert udp.server_address == tcp.server_address and udp.server_address[0] == "127.0.0.1"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(5)
            s.sendto(packet(), udp.server_address)
            short = dns.message.from_wire(s.recv(65535))
        assert short.flags & dns.flags.TC and not short.answer
        with socket.create_connection(tcp.server_address, timeout=5) as s, s.makefile("rb") as read:
            query = packet()
            s.sendall(len(query).to_bytes(2, "big") + query)
            whole = read.read(int.from_bytes(read.read(2), "big"))
        assert whole[2:] == many[2:]
    finally:
        for server in (udp, tcp):
            server.shutdown()
            server.server_close()


@pytest.fixture
def program(mod, monkeypatch, tmp_path):
    """Puts a stand-in for dnsx in its place, which prints `text` and writes down how it was started."""
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    started = {}

    def play(text="", code=0):
        def run(cmd, *, cwd, env, stdin, stdout, stderr, check):
            started.update(cmd=cmd, env=env)
            stdout.write(text.encode())
            return mod.subprocess.CompletedProcess(cmd, code)
        monkeypatch.setattr(mod.subprocess, "run", run)
        return started
    return play


def test_dnsx_is_told_two_names_one_resolver_and_to_ask_its_makers_nothing(mod, program, capsys):
    started = program(json.dumps({"host": NAME, "a": ["192.0.2.10"], "resolver": ["127.0.0.1:1"], "status_code": "NOERROR"}) + "\n")
    assert mod.main(argv()) == 0
    cmd = started["cmd"]
    assert cmd[:3] == [mod.BINARY, "-l", f"{NAME},{dnsnames.below(NAME)}"] and {"-duc", "-auth=false", "-silent"} <= set(cmd) and cmd[cmd.index("-r") + 1].startswith("udp:127.0.0.1:")
    assert set(started["env"]) == {"HOME"}
    assert json.loads(capsys.readouterr().out) == {"name": NAME, "result": True, "a": ["192.0.2.10"], "aaaa": []}


@pytest.mark.parametrize("text", ["", "no line\n", json.dumps({"host": "other.example.com", "a": ["192.0.2.1"]}), json.dumps({"host": NAME, "a": "192.0.2.1"}), json.dumps({"host": NAME, "a": ["x" * 46]}),
                                  "\n".join([json.dumps({"host": NAME})] * 2), "[" * 100000])
def test_a_line_that_is_none_or_out_of_form_is_no_result(mod, program, capsys, text):
    program(text)
    assert mod.main(argv()) == 0 and json.loads(capsys.readouterr().out) == {"name": NAME, "result": False}


def test_a_program_that_fails_is_told_in_a_fixed_line(mod, program, capsys):
    program(code=1)
    assert mod.main(argv()) == mod.NOT_RUN and capsys.readouterr().err == "resolve: the program ended with an error\n"


@pytest.mark.parametrize("changes", [{"name": "WWW.example.com"}, {"name": "www.example.com,other.test"}, {"name": "192.0.2.1"}, {"name": "example"}, {"name": "-a.example.com"}, {"name": ".".join(["a" * 63] * 3 + ["b" * 50, "test"])},
                                     {"resolver": "quad9"}, {"resolver": ""}, {"proxy": "http://192.0.2.1:9488"}, {"trust": "trust.pem"}])
def test_an_argument_out_of_form_starts_nothing(mod, program, capsys, changes):
    started = program()
    assert mod.main(argv(**changes)) == mod.BAD_ARGUMENTS and started == {}
    assert not any(value and value in capsys.readouterr().err for value in changes.values())


@pytest.mark.parametrize("words", [[], argv()[:-2], [*argv(), "--name", NAME], ["--name=x", *argv()[2:]]])
def test_each_flag_is_given_once(mod, words, capsys):
    assert mod.main(words) == mod.BAD_ARGUMENTS and "each of --name" in capsys.readouterr().err
