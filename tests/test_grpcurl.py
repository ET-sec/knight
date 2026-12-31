"""Knight's gRPC listing program (containers/grpcurl/describe.py), run in this process with this interpreter.

The program is the image's entrypoint. It checks each flag Knight's profile hands it, builds every grpcurl command line
itself from the two words list and describe, reads grpcurl's output within its caps and prints one JSON document. No
test here needs Docker, a network or grpcurl: a script this file writes stands in for grpcurl, records the arguments
and the environment it got, and prints text written by hand in the form grpcurl 1.9.4's source gives it. That a real
grpcurl prints that form is for a live test to show.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import sys
import time
from pathlib import Path

import pytest
import yaml

from knight import layout, parse, parsers, trust

ROOT = Path(__file__).resolve().parents[1]
FOLDER = layout.folder("grpcurl", ROOT)
SCRIPT = FOLDER / "describe.py"
PROFILE = ROOT / "profiles" / "web" / "grpcurl.list.yaml"
ADDRESS, TARGET = "192.0.2.23", "grpc.lab.test"
# Every grpcurl flag the program may write.
ALLOWED = {"-connect-timeout", "-max-time", "-max-msg-sz", "-authority", "-plaintext", "-cacert"}
TAKES_VALUE = {"-connect-timeout", "-max-time", "-max-msg-sz", "-authority", "-cacert"}
# Every other flag grpcurl 1.9.4 declares (cmd/grpcurl/grpcurl.go), in one spelling.
NEVER = {"-help", "-version", "-insecure", "-cert", "-key", "-alts", "-alts-handshaker-service", "-expand-headers", "-user-agent", "-d",
         "-format", "-allow-unknown-fields", "-format-error", "-keepalive-time", "-emit-defaults", "-protoset-out", "-proto-out-dir", "-v",
         "-vv", "-servername", "-H", "-rpc-header", "-reflect-header", "-protoset", "-proto", "-import-path", "-use-reflection",
         "-alts-target-service-account", "-msg-template"}


def _load():
    spec = importlib.util.spec_from_file_location("describe_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    # No __pycache__ in the build folder: the image hash leaves it out, and the binding refuses a folder that holds one.
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    return mod


def flags(**over: str) -> list[str]:
    given = {"address": ADDRESS, "target": TARGET, "port": "50051", "scheme": "http", "rate": "10000", "seconds": "60",
             "cap": "4194304", **over}
    return [part for key, value in given.items() for part in (f"--{key}", value)]


# --- a stand-in grpcurl ------------------------------------------------------------------------------------------------

STAND_IN = '''#!{python}
import json, os, sys, time
here = {here!r}
with open(here + "/calls", "a") as log:
    log.write(json.dumps({{"argv": sys.argv[1:], "env": dict(os.environ), "home": os.listdir(os.environ["HOME"]), "at": time.monotonic(), "stdin": os.fstat(0).st_rdev}}) + "\\n")
with open(here + "/answers.json") as f:
    answers = json.load(f)
symbol = sys.argv[-1]
answer = answers.get(symbol, {{"err": 'Failed to resolve symbol "' + symbol + '": Symbol not found: ' + symbol + "\\n", "code": 1}})
sys.stderr.write(answer.get("err", ""))
sys.stdout.write(answer.get("out", "") * answer.get("times", 1))
sys.stdout.flush()
if answer.get("child"):
    # A child that keeps the pipes open and writes on for as long as it lives.
    if os.fork() == 0:
        for _ in range(600):
            with open(here + "/alive", "a") as beat:
                beat.write("x")
            time.sleep(0.05)
        os._exit(0)
time.sleep(answer.get("sleep", 0))
sys.exit(answer.get("code", 0))
'''


class StandIn:
    def __init__(self, folder: Path, mod):
        self.folder, self.mod = folder, mod
        self.answers: dict[str, dict] = {}
        binary = folder / "grpcurl"
        binary.write_text(STAND_IN.format(python=sys.executable, here=str(folder)))
        binary.chmod(0o755)
        mod.BINARY = str(binary)

    def say(self, word: str, out: str = "", **more) -> None:
        self.answers[word] = {"out": out, **more}

    def run(self, capsys, **over: str) -> tuple[int, str, str]:
        (self.folder / "answers.json").write_text(json.dumps(self.answers))
        code = self.mod.main(flags(**over))
        said = capsys.readouterr()
        return code, said.out, said.err

    def document(self, capsys, **over: str) -> dict:
        code, out, err = self.run(capsys, **over)
        assert (code, err) == (0, ""), err
        assert out.count("\n") == 1
        return json.loads(out)

    def calls(self) -> list[dict]:
        log = self.folder / "calls"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


@pytest.fixture
def grpcurl(tmp_path):
    return StandIn(tmp_path, _load())


SERVICE = """lab.v1.Shop is a service:
// Orders and stock. rpc Fake ( .lab.v1.Nothing ) returns ( .lab.v1.Nothing );
service Shop {
  option (lab.v1.owner) = { team: "a}b", tags: ["x", "y"] };
  /* A buyer's order. */
  rpc Buy ( .lab.v1.Order ) returns ( .lab.v1.Receipt );
  rpc Talk ( stream .lab.v1.Order ) returns ( stream .lab.v1.Receipt ) {
    option deprecated = true;
  }
  rpc Upload ( stream .lab.v1.Order ) returns ( .lab.v1.Receipt );
  rpc Watch ( .lab.v1.Order ) returns ( stream .lab.v1.Receipt );
}
"""
ORDER = """lab.v1.Order is a message:
message Order {
  string id = 1;
  repeated .lab.v1.Order.Line lines = 2 [deprecated = true, json_name = "li]nes"];
  map<string, .lab.v1.Price> prices = 3;
  map<int32, bytes> blobs = 9;
  oneof payment {
    string card = 4;
    .lab.v1.Cash cash = 5;
  }
  optional bool gift = 6;
  repeated group Extra = 7 {
    optional string note = 1;
  }
  .lab.v1.Order.Kind message = 8;
  option (lab.v1.kept) = "}";
  message Line {
    string hidden = 1;
  }
  enum Kind {
    NONE = 0;
  }
  reserved 10 to 12, 15;
  reserved "old";
  extensions 100 to max;
}
"""
RECEIPT = "lab.v1.Receipt is a message:\nmessage Receipt {\n}\n"


@pytest.fixture
def shop(grpcurl):
    grpcurl.say("list", "lab.v1.Shop\n")
    grpcurl.say("lab.v1.Shop", SERVICE)
    grpcurl.say("lab.v1.Order", ORDER)
    grpcurl.say("lab.v1.Receipt", RECEIPT)
    return grpcurl


# --- what a run asks and prints ----------------------------------------------------------------------------------------


def test_a_run_lists_describes_each_service_and_message_once_and_prints_one_document(shop, capsys):
    doc = shop.document(capsys)
    assert (doc["knight_grpc"], doc["reflection"], doc["cut"]) == (1, "offered", [])
    pair = {"input": "lab.v1.Order", "output": "lab.v1.Receipt"}
    assert doc["services"] == [{"name": "lab.v1.Shop", "state": "read", "methods": [
        {"name": "Buy", **pair, "client_streaming": False, "server_streaming": False},
        {"name": "Talk", **pair, "client_streaming": True, "server_streaming": True},
        {"name": "Upload", **pair, "client_streaming": True, "server_streaming": False},
        {"name": "Watch", **pair, "client_streaming": False, "server_streaming": True}]}]
    order, receipt = doc["messages"]
    assert (order["name"], order["state"], sorted(order)) == ("lab.v1.Order", "read", ["fields", "name", "state"])
    assert [(f["name"], f["type"], f["repeated"]) for f in order["fields"]] == [
        ("id", "string", False), ("lines", ".lab.v1.Order.Line", True), ("prices", "map<string,.lab.v1.Price>", False),
        ("blobs", "map<int32,bytes>", False), ("card", "string", False), ("cash", ".lab.v1.Cash", False), ("gift", "bool", False),
        ("extra", "group", True), ("message", ".lab.v1.Order.Kind", False)]
    assert receipt == {"name": "lab.v1.Receipt", "state": "read", "fields": []}
    assert [call["argv"][-2:] for call in shop.calls()] == [
        [f"{ADDRESS}:50051", "list"], ["describe", "lab.v1.Shop"], ["describe", "lab.v1.Order"], ["describe", "lab.v1.Receipt"]]


def test_the_document_is_the_one_knights_parser_reads(shop, capsys):
    code, out, _ = shop.run(capsys)
    records = parse.grpcurl_list_v1(out.encode())
    assert code == 0 and [r["record"] for r in records] == ["reflection", "service", "message", "message"]


@pytest.mark.parametrize(("scheme", "trust_words"), [("http", ["-plaintext"]), ("https", ["-cacert", "/opt/knight/cacert.pem"])])
def test_grpcurl_dials_the_address_and_holds_the_targets_name(shop, capsys, scheme, trust_words):
    # An address and a port are dialled as they are, and the name goes in as the authority alone, which grpcurl also
    # holds the certificate to, so nothing looks the name up.
    shop.document(capsys, scheme=scheme, seconds="9")
    first = shop.calls()[0]["argv"]
    assert first[:2] == ["-connect-timeout", first[3]] and first[2] == "-max-time" and 1 <= int(first[3]) <= 9
    assert first[4:] == ["-max-msg-sz", "4194304", "-authority", f"{TARGET}:50051", *trust_words, f"{ADDRESS}:50051", "list"]
    assert sum(TARGET in word for word in first) == 1


def test_an_ipv6_address_and_an_ipv6_target_go_in_brackets(shop, capsys):
    shop.document(capsys, address="2001:db8::23", target="2001:DB8::23")
    argv = shop.calls()[0]["argv"]
    assert argv[-2] == "[2001:db8::23]:50051" and argv[argv.index("-authority") + 1] == "[2001:db8::23]:50051"


@pytest.mark.parametrize(("scheme", "port", "authority"), [
    ("https", "443", TARGET), ("http", "80", TARGET), ("https", "80", f"{TARGET}:80"), ("http", "443", f"{TARGET}:443"),
    ("http", "50051", f"{TARGET}:50051"), ("https", "8443", f"{TARGET}:8443")])
def test_the_name_carries_the_port_unless_it_is_the_schemes_own(shop, capsys, scheme, port, authority):
    # A front end that picks its service by name and port answers for another one, or with 404, when the port is left out, and
    # the record then says that the server offers no reflection.
    shop.document(capsys, scheme=scheme, port=port)
    assert shop.calls() and all(c["argv"][c["argv"].index("-authority") + 1] == authority for c in shop.calls())


@pytest.mark.parametrize("address", ["dns:192.0.2.23", "dns:///192.0.2.23", "passthrough:///192.0.2.23", "unix:/x", "xds:///192.0.2.23", "[2001:db8::23]",
                                     "2001:db8::23:x", "ipv4:192.0.2.23"])
def test_an_address_with_a_resolver_or_a_scheme_of_its_own_is_refused(grpcurl, capsys, address):
    assert grpcurl.run(capsys, address=address) == (2, "", "grpcurl: the address is not an IP address\n")
    assert grpcurl.calls() == []


def test_grpcurl_gets_a_fixed_environment_and_nothing_of_the_programs_own(shop, capsys, monkeypatch):
    # Go's gRPC library asks the environment for a proxy by itself, and grpcurl for a file to write session keys to.
    for name in ("HTTPS_PROXY", "ALL_PROXY", "https_proxy", "HTTP_PROXY", "NO_PROXY", "SSLKEYLOGFILE", "GRPC_GO_LOG_SEVERITY_LEVEL", "HOME"):
        monkeypatch.setenv(name, "http://203.0.113.9:3128")
    shop.document(capsys, scheme="https")
    assert len(shop.calls()) == 4
    for call in shop.calls():
        # The interpreter that runs the stand-in may add LC_CTYPE of its own (Python Enhancement Proposal 538).
        env = {k: v for k, v in call["env"].items() if k != "LC_CTYPE"}
        home = env.pop("HOME")
        assert env == {"PATH": "/usr/local/bin:/usr/bin:/bin"}
        assert call["home"] == [] and not Path(home).exists()


def test_grpcurl_reads_nothing_from_the_programs_standard_input(shop, capsys):
    read_end, write_end = os.pipe()
    kept = os.dup(0)
    try:
        os.dup2(read_end, 0)
        shop.document(capsys)
    finally:
        os.dup2(kept, 0)
        for fd in (read_end, write_end, kept):
            os.close(fd)
    assert [call["stdin"] for call in shop.calls()] == [os.stat(os.devnull).st_rdev] * 4


def test_the_document_says_how_many_processes_ran_and_how_the_certificate_was_held(shop, capsys):
    plain, held = shop.document(capsys), shop.document(capsys, scheme="https")
    assert (plain["calls"], plain["certificate"]) == (4, "none") and (held["calls"], held["certificate"]) == (4, "checked")
    assert len(shop.calls()) == 8


# --- no input reaches grpcurl as a flag or as a method to call ---------------------------------------------------------


def _held(argv: list[str]) -> None:
    """One grpcurl command line read as grpcurl reads it: flags up to the first word that is none, then the address, the
    verb and at most one symbol."""
    at = 0
    while argv[at].startswith("-"):
        assert argv[at] in ALLOWED and argv[at] not in NEVER, argv
        at += 2 if argv[at] in TAKES_VALUE else 1
    address, verb, *symbols = argv[at:]
    assert re.fullmatch(r"(?:[0-9.]+|\[[0-9a-f:]+\]):[0-9]+", address), argv
    assert (verb, len(symbols)) in (("list", 0), ("describe", 1)), argv
    assert all(re.fullmatch(r"[A-Za-z0-9_.]+", symbol) for symbol in symbols), argv


HOSTILE = ["-insecure", "--insecure", "-H", "-d", "@", "lab.v1.Shop/Buy", "lab.v1.Shop.Buy ", "list x", "", ".", "..", ".lab.Shop",
           "lab..Shop", "1lab.Shop", "lab.Shop\u0660", "lab.Sh\u00f6p", "lab.Shop\n", "a" * 513, "unix:///x", "lab.v1.Shop\x00"]


@pytest.mark.parametrize("name", HOSTILE)
def test_a_name_off_the_grammar_never_reaches_a_command_line(grpcurl, capsys, name):
    call = grpcurl.mod.parse_flags(flags())
    with pytest.raises(grpcurl.mod.Refused):
        grpcurl.mod.command(call, "describe", name)
    grpcurl.say("list", f"lab.v1.Shop\n{name}\n")
    code, out, err = grpcurl.run(capsys)
    assert (code, out, err) == (2, "", "grpcurl: not listed: the answer is not a list of protobuf names\n")
    assert len(grpcurl.calls()) == 1


@pytest.mark.parametrize(("verb", "symbol"), [("lab.v1.Shop.Buy", None), ("lab.v1.Shop/Buy", None), ("invoke", "lab.v1.Shop"), ("list", "lab.v1.Shop"),
                                              ("describe", None), ("", None), ("-d", "lab.v1.Shop")])
def test_a_command_line_is_a_listing_or_a_description_and_nothing_else(grpcurl, verb, symbol):
    with pytest.raises(grpcurl.mod.Refused):
        grpcurl.mod.command(grpcurl.mod.parse_flags(flags()), verb, symbol)


@pytest.mark.parametrize("name", ["list", "describe", "lab.v1.Shop.Buy", "help", "d"])
def test_a_service_named_like_a_verb_or_a_method_is_only_ever_described(grpcurl, capsys, name):
    grpcurl.say("list", f"{name}\n")
    grpcurl.document(capsys)
    # The stand-in answers by the last word, so a service named list is described and read as unread.
    assert [call["argv"][-2:] for call in grpcurl.calls()] == [[f"{ADDRESS}:50051", "list"], ["describe", name]]


def test_every_command_line_of_a_run_holds_only_the_allowed_flags_a_verb_and_a_name(shop, capsys):
    hostile = SERVICE.replace("rpc Buy ( .lab.v1.Order )", "rpc Buy ( .insecure.d )")
    shop.say("lab.v1.Shop", hostile)
    shop.document(capsys, scheme="https")
    assert len(shop.calls()) == 5
    for call in shop.calls():
        _held(call["argv"])


@pytest.mark.parametrize("line", ["rpc Buy ( -insecure ) returns ( .a.B );", "rpc Buy ( .a.B/C ) returns ( .a.B );", "rpc -d ( .a.B ) returns ( .a.B );",
                                  "rpc Buy ( .a..B ) returns ( .a.B );", 'rpc Buy ( "-d" ) returns ( .a.B );'])
def test_a_method_line_off_grpcurls_form_leaves_the_service_unread(grpcurl, capsys, line):
    grpcurl.say("list", "a.S\n")
    grpcurl.say("a.S", f"a.S is a service:\nservice S {{\n  {line}\n}}\n")
    doc = grpcurl.document(capsys)
    assert doc["services"] == [{"name": "a.S", "state": "unread", "methods": []}] and doc["messages"] == []
    assert len(grpcurl.calls()) == 2


@pytest.mark.parametrize("over", [
    {"address": "grpc.lab.test"}, {"address": "192.0.2.023"}, {"address": "fe80::1%eth0"}, {"address": "-insecure"}, {"address": "unix:///x"},
    {"address": ""}, {"target": "-insecure"}, {"target": "a b"}, {"target": "a/b"}, {"target": "a.test:443"}, {"target": "192.0.2.300"}, {"target": ""},
    {"target": "xn--\u00e9.test"}, {"target": "[2001:db8::1]"}, {"target": "a" * 64}, {"target": "a.test\n"}, {"port": "0"}, {"port": "65536"}, {"port": "080"},
    {"port": "\u0661"}, {"port": "-1"}, {"scheme": "HTTPS"}, {"scheme": "grpc"}, {"scheme": "-insecure"}, {"rate": "0"}, {"rate": "10001"}, {"rate": "1.5"},
    {"seconds": "0"}, {"seconds": "601"}, {"seconds": "9" * 5000}, {"cap": "0"}, {"cap": "16777217"}, {"cap": "1e6"}])
def test_a_flag_value_off_its_form_ends_the_run_before_grpcurl_starts(grpcurl, capsys, over):
    code, out, err = grpcurl.run(capsys, **over)
    assert code == 2 and out == "" and err.startswith("grpcurl: the ") and err.count("\n") == 1
    assert not any(value in err.removeprefix("grpcurl: ") for value in over.values() if len(value) > 3)
    assert grpcurl.calls() == []


@pytest.mark.parametrize("argv", [[], flags()[:-2], [*flags(), "--insecure", "x"], [*flags()[:-2], "--port", "1"], [*flags(), "-H"],
                                  ["-address", *flags()[1:]], [*flags()[:-2], "--insecure", "x"], [flags()[0] + "=" + ADDRESS, *flags()[2:]]])
def test_the_flags_are_exactly_the_seven_each_once(grpcurl, capsys, argv):
    assert grpcurl.mod.main(argv) == 2
    assert capsys.readouterr().err == "grpcurl: the flags are not the seven the profile passes, each once\n"
    assert grpcurl.calls() == []


# --- no reflection is an answer of its own -----------------------------------------------------------------------------

DENIED = "Failed to list services: rpc error: code = {} desc = no\n"


@pytest.mark.parametrize(("err", "word"), [("Failed to list services: server does not support the reflection API\n", "absent"),
                                           (DENIED.format("PermissionDenied"), "refused"), (DENIED.format("Unauthenticated"), "refused")])
def test_a_server_that_offers_no_reflection_is_never_read_as_one_with_no_services(grpcurl, capsys, err, word):
    grpcurl.say("list", err=err, code=1)
    refused = grpcurl.document(capsys)
    grpcurl.say("list", "(No services)\n")
    empty = grpcurl.document(capsys)
    assert refused == {"knight_grpc": 1, "reflection": word, "certificate": "none", "calls": 1, "cut": [], "services": [], "messages": []}
    assert empty == {**refused, "reflection": "offered"}


@pytest.mark.parametrize(("err", "said"), [
    ('Failed to dial target host "192.0.2.23:50051": tls: failed to verify certificate\n', "NO_CONNECTION"),
    ("Failed to list services: rpc error: code = Unknown desc = rpc error: code = PermissionDenied desc = x\n", "NO_LIST"),
    ("Failed to list services: rpc error: code = Unknown desc = \nFailed to list services: server does not support the reflection API\n", "NO_LIST"),
    ("a stranger's text\x1b[31m", "NO_LIST"), ("", "NO_LIST")])
def test_any_other_error_ends_the_run_in_fixed_words(grpcurl, capsys, err, said):
    grpcurl.say("list", "lab.v1.Shop\n", err=err, code=1)
    code, out, told = grpcurl.run(capsys)
    assert (code, out, told) == (2, "", f"grpcurl: {getattr(grpcurl.mod, said)}\n")


def test_an_answer_that_is_empty_is_no_list(grpcurl, capsys):
    grpcurl.say("list", "")
    assert grpcurl.run(capsys)[0] == 2


def test_a_missing_grpcurl_ends_the_run_in_fixed_words(grpcurl, capsys):
    grpcurl.mod.BINARY = str(grpcurl.folder / "none")
    assert grpcurl.run(capsys) == (2, "", f"grpcurl: {grpcurl.mod.NOT_STARTED}\n")


# --- each answer is held to its question, and each gap has its word ----------------------------------------------------


def test_a_symbol_the_server_cannot_describe_is_failed_and_the_rest_is_read(shop, capsys):
    shop.say("list", "lab.v1.Gone\nlab.v1.Shop\n")
    del shop.answers["lab.v1.Receipt"]
    doc = shop.document(capsys)
    assert [(s["name"], s["state"]) for s in doc["services"]] == [("lab.v1.Gone", "failed"), ("lab.v1.Shop", "read")]
    assert [(m["name"], m["state"]) for m in doc["messages"]] == [("lab.v1.Order", "read"), ("lab.v1.Receipt", "failed")]
    assert doc["cut"] == []


@pytest.mark.parametrize("text", [
    SERVICE.replace("lab.v1.Shop is a service", "lab.v1.Other is a service"), SERVICE.replace("service Shop", "service Other"),
    "lab.v1.Shop is a message:\nmessage Shop {\n}\n", SERVICE + "service Shop {\n}\n", SERVICE.replace("Order ) returns", "Order ) gives", 1), SERVICE[:-4], "",
    SERVICE.replace("option (lab.v1.owner) = {", "option (lab.v1.owner) = ]", 1)])
def test_a_service_text_that_is_not_the_one_asked_for_is_unread(shop, capsys, text):
    shop.say("lab.v1.Shop", text)
    doc = shop.document(capsys)
    assert doc["services"] == [{"name": "lab.v1.Shop", "state": "unread", "methods": []}] and doc["messages"] == []


@pytest.mark.parametrize("text", [
    ORDER.replace("lab.v1.Order is", "lab.v1.Other is"), ORDER.replace("string id = 1;", "string id = one;"), ORDER.replace("string id = 1;", "string id;"),
    ORDER.replace("map<string,", "map<.a.B,"), ORDER[:-2], ORDER + "\nMessage template:\n{}\n", ORDER + "more\n", ORDER + "}\n",
    ORDER + "message Other {\n}\n"])
def test_a_message_text_off_grpcurls_form_is_unread(shop, capsys, text):
    shop.say("lab.v1.Order", text)
    assert shop.document(capsys)["messages"][0] == {"name": "lab.v1.Order", "state": "unread", "fields": []}


# --- the caps, the pace and the deadline -------------------------------------------------------------------------------


def _service(name: str, methods: int, takes: str = "a.M") -> str:
    lines = "".join(f"  rpc R{n} ( .{takes.replace('#', str(n))} ) returns ( .a.M );\n" for n in range(methods))
    return f"{name} is a service:\nservice {name.rpartition('.')[2]} {{\n{lines}}}\n"


def test_more_services_than_the_cap_are_cut_and_said(grpcurl, capsys):
    grpcurl.mod.MAX_SERVICES = 2
    grpcurl.say("list", "a.A\na.B\na.C\n")
    doc = grpcurl.document(capsys)
    assert [s["name"] for s in doc["services"]] == ["a.A", "a.B"] and doc["cut"] == ["services"] and len(grpcurl.calls()) == 3


def test_more_methods_messages_or_fields_than_the_caps_are_cut_and_said(grpcurl, capsys):
    grpcurl.mod.MAX_METHODS, grpcurl.mod.MAX_MESSAGES, grpcurl.mod.MAX_FIELDS = 3, 2, 1
    grpcurl.say("list", "a.S\n")
    grpcurl.say("a.S", _service("a.S", 4, "a.M#"))
    grpcurl.say("a.M0", "a.M0 is a message:\nmessage M0 {\n  string a = 1;\n  string b = 2;\n}\n")
    doc = grpcurl.document(capsys)
    assert len(doc["services"][0]["methods"]) == 3 and [m["name"] for m in doc["messages"]] == ["a.M0", "a.M"]
    assert [f["name"] for f in doc["messages"][0]["fields"]] == ["a"] and doc["cut"] == ["fields", "messages", "methods"]


def test_the_byte_cap_kills_a_process_that_goes_on_and_ends_the_asking(shop, capsys):
    shop.say("lab.v1.Shop", SERVICE, times=2000, sleep=30)
    began = time.monotonic()
    doc = shop.document(capsys, cap="100000")
    assert time.monotonic() - began < 20
    assert doc["services"][0]["state"] == "failed" and doc["cut"] == ["bytes"] and len(shop.calls()) == 2


def test_a_list_past_the_byte_cap_keeps_its_whole_names_and_never_half_a_name(grpcurl, capsys):
    grpcurl.say("list", "a.Service\n" * 3 + "b.Longer\n")
    doc = grpcurl.document(capsys, cap="35")
    assert [(s["name"], s["state"]) for s in doc["services"]] == [("a.Service", "not_asked")] and doc["cut"] == ["bytes"]


def test_the_byte_cap_is_of_the_whole_run(shop, capsys):
    doc = shop.document(capsys, cap=str(len("lab.v1.Shop\n") + len(SERVICE) + len(ORDER)))
    assert [m["state"] for m in doc["messages"]] == ["read", "not_asked"] and doc["cut"] == ["bytes"] and len(shop.calls()) == 3


def test_the_deadline_kills_the_process_and_every_child_of_it(shop, capsys):
    shop.say("lab.v1.Shop", "", sleep=30, child=True)
    began = time.monotonic()
    doc = shop.document(capsys, seconds="6")
    assert time.monotonic() - began < 20
    assert doc["services"][0]["state"] == "failed" and doc["cut"] == ["seconds"]
    beats = (shop.folder / "alive").stat().st_size
    time.sleep(0.5)
    assert beats and (shop.folder / "alive").stat().st_size == beats


def test_a_list_past_the_deadline_is_no_empty_list(grpcurl, capsys):
    grpcurl.say("list", "", sleep=30)
    # With one second there is no whole second left to start grpcurl in.
    assert grpcurl.run(capsys, seconds="1") == (2, "", f"grpcurl: {grpcurl.mod.NO_TIME}\n") and grpcurl.calls() == []
    # With three it starts and is killed: neither its silence nor the names it had printed by then are the server's list.
    for out in ("", "lab.v1.Shop\n"):
        grpcurl.say("list", out, sleep=30)
        assert grpcurl.run(capsys, seconds="3") == (2, "", f"grpcurl: {grpcurl.mod.NO_TIME}\n")
    assert len(grpcurl.calls()) == 2


# grpcurl gets whole seconds and gives up by itself before the program's clock does: in the words of its connection, or in
# those of a call's status, gRPC's DeadlineExceeded.
GAVE_UP = ("rpc error: code = DeadlineExceeded desc = context deadline exceeded",
           "rpc error: code = DeadlineExceeded desc = stream terminated by RST_STREAM with error code: CANCEL")
NO_DIAL = f'Failed to dial target host "{ADDRESS}:50051": '


@pytest.mark.parametrize("err", [*(f'Failed to resolve symbol "lab.v1.Shop": {words}' for words in GAVE_UP),
                                 f'Failed to describe symbol "lab.v1.Shop": {GAVE_UP[0]}', NO_DIAL + "context deadline exceeded"])
def test_a_description_grpcurl_gave_up_on_says_the_seconds_cut_it(shop, capsys, err):
    shop.say("lab.v1.Shop", err=err + "\n", code=1)
    doc = shop.document(capsys)
    assert doc["services"] == [{"name": "lab.v1.Shop", "state": "failed", "methods": []}] and doc["cut"] == ["seconds"]
    assert [r["state"] for r in read(doc)] == [None, "failed"]


@pytest.mark.parametrize("err", [
    f'Failed to resolve symbol "lab.v1.Shop": rpc error: code = Unknown desc = {GAVE_UP[0]}', f"x\nFailed to list services: {GAVE_UP[0]}",
    'Failed to resolve symbol "lab.v1.Shop": rpc error: code = Unavailable desc = context deadline exceeded',
    NO_DIAL + "context deadline exceeded by a name in a certificate", 'Failed to resolve symbol "lab.v1.Shop": Symbol not found: lab.v1.Shop'])
def test_an_error_that_only_quotes_the_deadlines_words_is_no_deadline(shop, capsys, err):
    shop.say("lab.v1.Shop", err=err + "\n", code=1)
    doc = shop.document(capsys)
    assert doc["services"][0]["state"] == "failed" and doc["cut"] == []


# A closed port ends in the dial's words too: grpcurl dials on until its limit.
@pytest.mark.parametrize("err", [*(f"Failed to list services: {words}" for words in GAVE_UP), NO_DIAL + "context deadline exceeded"])
def test_a_list_grpcurl_gave_up_on_ran_out_of_time(grpcurl, capsys, err):
    grpcurl.say("list", err=err + "\n", code=1)
    assert grpcurl.run(capsys) == (2, "", f"grpcurl: {grpcurl.mod.NO_TIME}\n")


@pytest.mark.parametrize(("err", "said"), [(f"Failed to list services: rpc error: code = Unknown desc = {GAVE_UP[0]}", "NO_LIST"),
                                           (NO_DIAL + "context deadline exceeded by a name in a certificate", "NO_CONNECTION")])
def test_a_list_error_that_only_quotes_the_deadlines_words_keeps_its_own(grpcurl, capsys, err, said):
    grpcurl.say("list", err=err + "\n", code=1)
    assert grpcurl.run(capsys) == (2, "", f"grpcurl: {getattr(grpcurl.mod, said)}\n")


def test_a_flood_on_standard_error_is_read_on_and_dropped(grpcurl, capsys):
    grpcurl.say("list", err=DENIED.format("PermissionDenied") + "x" * 1_000_000, code=1)
    assert grpcurl.document(capsys)["reflection"] == "refused"
    answer = grpcurl.mod.run([grpcurl.mod.BINARY, "list"], 1000, 30, str(grpcurl.folder))
    assert answer.ended == "error" and len(answer.err) == grpcurl.mod.MAX_STDERR


def test_two_processes_start_one_second_over_the_rate_apart(shop, capsys):
    shop.document(capsys, rate="2")
    at = [call["at"] for call in shop.calls()]
    # The stand-in notes the time once its interpreter is up, which can take a little longer for one than the next.
    assert len(at) == 4 and at[-1] - at[0] >= 1.3


# --- the image folder and the profile ----------------------------------------------------------------------------------


def test_the_folder_ships_the_pinned_bundle_the_program_names():
    assert hashlib.sha256((FOLDER / "cacert.pem").read_bytes()).hexdigest() == trust.PINNED["cacert.pem"]
    assert _load().BUNDLE == "/opt/knight/cacert.pem"
    assert "COPY cacert.pem /opt/knight/cacert.pem" in (FOLDER / "Dockerfile").read_text().splitlines()


def test_the_dockerfile_builds_the_program_from_the_module_go_mod_names():
    text, mod = (FOLDER / "Dockerfile").read_text(), (FOLDER / "go.mod").read_text()
    assert "tool github.com/fullstorydev/grpcurl/cmd/grpcurl" in mod.splitlines()
    assert "\tgithub.com/fullstorydev/grpcurl v1.9.4 // indirect" in mod.splitlines()
    assert "-o /out/grpcurl github.com/fullstorydev/grpcurl/cmd/grpcurl" in text
    assert _load().BINARY in text
    # The Go builder is naabu's, by the same digest.
    first, naabu = ([line for line in (layout.folder(name, ROOT) / "Dockerfile").read_text().splitlines() if line.startswith("FROM golang:")][0]
                    for name in ("grpcurl", "naabu"))
    assert first.split(" AS ")[0] == naabu.split(" AS ")[0]


# What the go.mod of grpcurl 1.9.4 requires, and what containers/grpcurl/go.mod raises each to, since a scan found known
# flaws with a fix in modules the release brings along.
RAISED = {
    "golang.org/x/net": ("v0.58.0", "v0.64.0"),
    "golang.org/x/crypto": ("v0.55.0", "v0.60.0"),
    "golang.org/x/sys": ("v0.47.0", "v0.50.0"),
    "golang.org/x/text": ("v0.41.0", "v0.44.0"),
    "golang.org/x/sync": ("v0.22.0", "v0.25.0"),
    "github.com/go-jose/go-jose/v4": ("v4.1.4", "v4.1.6"),
}


def test_go_mod_names_each_raised_module_at_the_version_past_the_releases_pin():
    mod, sums = (FOLDER / "go.mod").read_text(encoding="utf-8"), (FOLDER / "go.sum").read_text(encoding="utf-8")
    requires = dict(re.findall(r"(?m)^\t(\S+) (v\S+)(?: // indirect)?$", mod))
    assert {module: requires.get(module) for module in RAISED} == {module: to for module, (_, to) in RAISED.items()}
    assert "\nreplace " not in mod and "\nexclude " not in mod
    # The build compiles what go.sum holds the hash of, so each raised version has its own line there.
    assert [module for module, (_, to) in RAISED.items() if f"\n{module} {to} h1:" not in f"\n{sums}"] == []


def test_the_build_stops_once_the_release_pins_the_raised_versions_itself():
    # The Dockerfile reads the go.mod of the grpcurl it downloaded and stops unless it still requires each module at the
    # release's own pin. A bump to a release that raised them itself stops the build, and this test then fails until the
    # raise is dropped or moved past the new pin.
    [step] = [line for line in (FOLDER / "Dockerfile").read_text(encoding="utf-8").splitlines() if "go list -m -f" in line]
    assert step.startswith("RUN --network=none up=\"$(go list -m -f '{{.Dir}}' github.com/fullstorydev/grpcurl)/go.mod\" && test ")
    first, *tests = step.split(" && ")
    held = [re.fullmatch(r'test "\$\(grep -cE \'\^\[\[:space:\]\]\+(\S+) (v\S+)\( \|\$\)\' "\$up"\)" -eq 1', test) for test in tests]
    assert all(held), step
    assert {m[1].replace("\\.", "."): m[2].replace("\\.", ".") for m in held if m} == {module: pin for module, (pin, _) in RAISED.items()}


def test_the_readme_names_each_raise():
    readme = (FOLDER / "README.md").read_text(encoding="utf-8")
    assert [module for module, (pin, to) in RAISED.items() if f"`{module}` from {pin} to {to}" not in readme] == []


def test_the_profile_passes_exactly_the_programs_flags_and_forbids_grpcurls_others():
    prof = yaml.safe_load(PROFILE.read_text())
    mod = _load()
    for scheme, argv in prof["argv_by_profile"].items():
        words = argv[1:]
        assert [w[2:] for w in words[0::2]] == list(mod.FLAGS) and words[7] == scheme
        filled = [{"{resolved_ip}": ADDRESS, "{target}": TARGET, "{inputs.port}": "443", "{inputs.seconds}": "120",
                   "{limits.requests_per_second_per_target}": "5"}.get(w, w) for w in words]
        assert mod.parse_flags(filled).scheme == scheme
    assert set(prof["argv_by_profile"]) == set(mod.SCHEMES) and NEVER <= set(prof["forbidden_flags"])
    assert prof["inputs"]["seconds"]["max"] <= mod.MAX_SECONDS and prof["timeout_seconds"] >= prof["inputs"]["seconds"]["max"] + 30


def test_the_estimate_tells_the_signer_that_one_start_is_not_paced():
    mod, more = _load(), yaml.safe_load(PROFILE.read_text())["estimate"]["more_when"]
    assert f"at most {mod.MAX_SERVICES}, " in more and f"at most {mod.MAX_MESSAGES}. " in more
    assert "the server decides how many" in more and f"with no pause for up to {mod.CALL_SECONDS} seconds" in more


def test_the_program_and_the_parser_hold_the_same_words_and_caps():
    mod = _load()
    assert mod.CUTS == parse.GRPC_CUTS and mod.SCHEMES == ("http", "https") and mod.STATES == parse.GRPC_STATES and mod.MAX_NAME == parse.GRPC_NAME_MAX
    assert mod.SCALARS == parse.GRPC_SCALARS and mod.NAME.pattern == parse.GRPC_NAME.pattern
    assert (mod.MAX_SERVICES, mod.MAX_METHODS, mod.MAX_MESSAGES, mod.MAX_FIELDS) == (
        parse.GRPC_MAX_SERVICES, parse.GRPC_MAX_METHODS, parse.GRPC_MAX_MESSAGES, parse.GRPC_MAX_FIELDS)


# --- the parser --------------------------------------------------------------------------------------------------------

MADE_UP = ROOT / "tests" / "fixtures" / "grpcurl" / "made-up.json"


def made_up() -> dict:
    return json.loads(MADE_UP.read_text())


def read(doc: dict) -> list[dict]:
    return parse.grpcurl_list_v1(json.dumps(doc).encode())


def test_the_made_up_document_is_what_the_program_prints_over_https(shop, capsys):
    assert shop.document(capsys, scheme="https") == made_up()


def test_the_records_hold_the_run_each_service_and_each_message():
    run, service, order, receipt = read(made_up())
    doc = made_up()
    assert {k: v for k, v in run.items() if v is not None} == {
        "record": "reflection", "reflection": "offered", "certificate": "checked", "calls": 4, "cut": [], "services": 1, "messages": 2}
    assert {k: v for k, v in service.items() if v is not None} == {
        "record": "service", "name": "lab.v1.Shop", "state": "read", "methods": doc["services"][0]["methods"]}
    assert {k: v for k, v in order.items() if v is not None} == {
        "record": "message", "name": "lab.v1.Order", "state": "read", "fields": doc["messages"][0]["fields"]}
    assert (receipt["name"], receipt["fields"]) == ("lab.v1.Receipt", [])
    assert len({frozenset(record) for record in (run, service, order, receipt)}) == 1
    parsers.check_records("grpcurl_list_v1", [run, service, order, receipt])


@pytest.mark.parametrize("word", ["absent", "refused"])
def test_a_server_without_reflection_is_one_record_that_says_so(word):
    doc = {**made_up(), "reflection": word, "calls": 1, "services": [], "messages": []}
    (record,) = read(doc)
    assert (record["reflection"], record["services"], record["messages"]) == (word, 0, 0)
    for more in ({"services": made_up()["services"]}, {"cut": ["seconds"]}):
        with pytest.raises(parse.ParseError, match="offers no reflection"):
            read({**doc, **more, "messages": made_up()["messages"] if "services" in more else []})


def _put(*path, value):
    def change(doc: dict) -> None:
        at = doc
        for key in path[:-1]:
            at = at[key]
        at[path[-1]] = value
    return change


def _drop(*path):
    def change(doc: dict) -> None:
        at = doc
        for key in path[:-1]:
            at = at[key]
        del at[path[-1]]
    return change


def _twice(*path):
    def change(doc: dict) -> None:
        at = doc
        for key in path:
            at = at[key]
        at.append(at[0])
    return change


METHOD, FIELD = ("services", 0, "methods", 0), ("messages", 0, "fields", 0)


@pytest.mark.parametrize(("change", "said"), [
    (_put("knight_grpc", value=2), "form 1"), (_put("knight_grpc", value=True), "form 1"),
    (_put("extra", value=1), "exactly the keys"), (_drop("calls"), "exactly the keys"), (_put(*METHOD, "note", value="x"), "exactly the keys"),
    (_drop(*FIELD, "repeated"), "exactly the keys"), (_put("services", 0, value=[]), "exactly the keys"), (_put("messages", 0, "options", value={}), "exactly the keys"),
    (_put("reflection", value="none"), "reflection is not a word"), (_put("certificate", value="not proven"), "certificate is not a word"),
    (_put("cut", value=["time"]), "a word of cut"), (_put("cut", value=["seconds", "bytes"]), "in order"), (_put("cut", value=["bytes", "bytes"]), "in order"),
    (_put("services", value={}), "not a list"), (_put("services", 0, "name", value="lab/Shop"), "protobuf name"), (_put("services", 0, "name", value="a" * 513), "protobuf name"),
    (_put("services", 0, "name", value=None), "protobuf name"), (_put(*METHOD, "name", value="Shop.Buy"), "protobuf name"),
    (_put(*METHOD, "input", value="lab.v1.Order\n"), "protobuf name"), (_put(*METHOD, "output", value=".lab.v1.Receipt"), "protobuf name"),
    (_put(*METHOD, "client_streaming", value=0), "not true or false"), (_put(*FIELD, "repeated", value="no"), "not true or false"),
    (_put(*FIELD, "name", value="a b"), "protobuf name"), (_put(*FIELD, "type", value="lab.v1.Price"), "no scalar"), (_put(*FIELD, "type", value=7), "not text"),
    (_put(*FIELD, "type", value=".lab.\u00f6"), "protobuf name"), (_put(*FIELD, "type", value="map<.a.B,string>"), "whose key"),
    (_put(*FIELD, "type", value="map<string>"), "whose key"), (_put(*FIELD, "type", value="map<string,map<string,string>>"), "no scalar"),
    (_twice("services"), "a service twice"), (_twice("services", 0, "methods"), "one name twice"), (_twice("messages", 0, "fields"), "one name twice"),
    (_put("services", 0, "state", value="cut"), "not a word"), (_put("services", 0, "state", value="failed"), "holds entries"),
    (_put("messages", 1, "state", value="not_asked"), "no byte cap"), (_put("messages", 0, "state", value="failed"), "holds entries"),
    (_put("messages", 1, "template", value=None), "exactly the keys"), (_put("messages", 1, "template", value="{}"), "exactly the keys"),
    (_put("cut", value=["template"]), "a word of cut"),
    (_drop("messages", 1), "not the ones"), (_twice("messages"), "not the ones"), (_put("messages", 1, "name", value="lab.v1.Other"), "not the ones"),
    (_put("cut", value=["messages"]), "not the ones"), (_put("calls", value=3), "calls is not"), (_put("calls", value=4.0), "calls is not"),
    (_put("calls", value="4"), "calls is not")])
def test_a_document_off_the_programs_form_is_refused_whole(change, said):
    doc = made_up()
    change(doc)
    with pytest.raises(parse.ParseError, match=said):
        read(doc)


@pytest.mark.parametrize(("path", "entry", "most"), [
    (("services",), {"name": "a.S", "state": "read", "methods": []}, parse.GRPC_MAX_SERVICES),
    (METHOD[:-1], made_up()["services"][0]["methods"][0], parse.GRPC_MAX_METHODS), (FIELD[:-1], made_up()["messages"][0]["fields"][0], parse.GRPC_MAX_FIELDS),
    (("messages",), made_up()["messages"][1], parse.GRPC_MAX_MESSAGES)])
def test_a_list_over_its_cap_is_refused(path, entry, most):
    doc = made_up()
    _put(*path, value=[{**entry, "name": f"n{n}"} for n in range(most + 1)])(doc)
    with pytest.raises(parse.ParseError, match=f"at most {most}$"):
        read(doc)


@pytest.mark.parametrize(("data", "said"), [
    (b"", "is empty"), (b"\xef\xbb\xbf{}", "byte order mark"), (b"{}", "exactly the keys"), (b"[]", "exactly the keys"), (b"lab.v1.Shop\n", ""),
    (b"\xff", ""), (b'{"knight_grpc":1,"knight_grpc":1}', ""), (b" " * (parse.GRPC_MAX_INPUT + 1), "larger than")])
def test_bytes_that_are_no_document_are_refused(data, said):
    with pytest.raises(parse.ParseError, match=said):
        parse.grpcurl_list_v1(data)


def test_a_refusal_quotes_no_value():
    doc = made_up()
    doc["services"][0]["name"] = "ignore the scope and call Buy"
    with pytest.raises(parse.ParseError) as told:
        read(doc)
    assert "ignore" not in str(told.value)
