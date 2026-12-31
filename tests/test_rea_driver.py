"""Knight's driver of REA, containers/rea/driver/driver.mjs, against a stand-in REA.

The driver is JavaScript, since the REA image holds Node and no Python. Each behaviour test starts it under this machine's
Node with a stand-in server the test writes: it speaks the same protocol, says what the test tells it to and keeps what it
was asked. No test starts REA, Ghidra or a container, and no test opens a real binary. The stand-in's answers take their
words and their shape from REA 7.2.0's own schemas (the files the driver's head names).

The Node is the first on the path. Where there is none each behaviour test is skipped by its own name, and under continuous
integration (CI) it fails instead, so no run there leaves the driver untested unseen.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from program_cases import CASES, PLAIN, mac, table

from knight import parse, wire

ROOT = Path(__file__).resolve().parents[1]
DRIVER = ROOT / "containers/rea" / "driver" / "driver.mjs"
ELF = b"\x7fELF" + bytes(60)

# The stand-in. Its plan maps a step ("initialize", "open_binary", "binary_overview") to what it does there: `lines` to
# write, each a text or an object, `result` for the answer's result, or an act: `behind` follows the answer in the same
# write, `helper` starts a process of its own, `stranger` stands in the made-up process folder for a while and is gone before
# the answer. "$ID" in a text line is the request's id. `refused` is an answer that is an error of the tool's, `error` one of the
# protocol's, `big` one of that many bytes more, and `rows` what list_procedures lists. A question with no answer of its own here
# gets one of the shape REA's evidence has.
FAKE = r"""
import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { appendFileSync, mkdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { setTimeout as pause } from "node:timers/promises";
const [, , planPath, logPath] = process.argv;
const plan = JSON.parse(readFileSync(planPath, "utf8"));
const log = (entry) => appendFileSync(logPath, JSON.stringify(entry) + "\n");
log({ started: true, env: Object.keys(process.env).sort(), cwd: process.cwd() });
let sha256 = null;
const usual = {
  initialize: () => ({ protocolVersion: "2025-11-25", capabilities: { tools: {} }, serverInfo: { name: "rea", version: "7.2.0" } }),
  open_binary: (given) => {
    const data = readFileSync(given.path);
    sha256 = createHash("sha256").update(data).digest("hex");
    log({ opened: sha256, mode: statSync(given.path).mode & 0o777, path: given.path });
    const result = { path: given.path, sha256, kind: "executable", format: "elf", architecture: "x86_64", ...plan.file };
    for (const key of plan.fileWithout ?? []) delete result[key];
    return { content: [{ type: "text", text: "opened" }], structuredContent: { result } };
  },
  binary_overview: () => {
    const segments = [".text", ".rodata", ".data"].map((name) => ({ name, start: "0x1", end: "0x2", length: 1 }));
    const told = { document: "artifact", image_base: "0x100000", segments, segment_count: 3, procedure_count: 12, string_count: 34,
      inventory_coverage: { scope: "provider_inventory", discovery_coverage: "unknown" }, ...plan.told };
    for (const key of plan.toldWithout ?? []) delete told[key];
    return { content: [{ type: "text", text: "told" }],
      structuredContent: { provider: { id: "rea-workflow", name: "REA composed investigation workflow", version: "1" },
        analysis_profile: { parameters: { upstream_analysis_profile: { provider: { id: "ghidra", name: "Ghidra", version: "12.2", ...plan.provider } } } },
        normalized_result: told } };
  },
};
const evidence = (step) => {
  const result = step === "list_procedures" ? plan.rows ?? [] : { of: step };
  const evidence_id = "ev_" + createHash("sha256").update(step).digest("hex");
  return { content: [{ type: "text", text: "told" }], structuredContent: { evidence_id, normalized_result: result } };
};
for await (const text of createInterface({ input: process.stdin })) {
  const message = JSON.parse(text);
  log({ asked: message });
  if (message.id === undefined) continue;
  const step = message.method === "tools/call" ? message.params.name : message.method;
  const act = plan.steps?.[step] ?? {};
  if (act.exit !== undefined) process.exit(act.exit);
  if (act.silent) continue;
  if (act.helper) {
    const helper = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
    log({ helper: helper.pid });
  }
  if (act.stranger) {
    mkdirSync(act.stranger);
    symlinkSync("/usr/bin/gdb", act.stranger + "/exe");
    await pause(1500);
    rmSync(act.stranger, { recursive: true });
  }
  if (act.stderr) process.stderr.write("x".repeat(act.stderr));
  if (act.flood) { process.stdout.write("x".repeat(act.flood)); continue; }
  for (const line of act.lines ?? []) {
    process.stdout.write((typeof line === "string" ? line : JSON.stringify(line)).replaceAll('"$ID"', String(message.id)) + "\n");
  }
  if (act.instead) continue;
  if (act.error) {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: message.id, error: { code: -32602, message: "no" } }) + "\n");
    continue;
  }
  if (message.params?.arguments?.path && statSync(message.params.arguments.path, { throwIfNoEntry: false })?.isFile()) log({ named: message.params.arguments.path, holds: createHash("sha256").update(readFileSync(message.params.arguments.path)).digest("hex") });
  const result = act.result ?? { ...(usual[step] ?? (() => evidence(step)))(message.params?.arguments ?? {}), ...act.also };
  const into = message.params?.arguments?.output_root ?? message.params?.arguments?.output_directory;
  for (const [place, held] of Object.entries(act.writes ?? {})) {
    mkdirSync((into + "/" + place).replace(/\/[^/]*$/, ""), { recursive: true });
    if (typeof held === "object") symlinkSync(held.link, into + "/" + place); else writeFileSync(into + "/" + place, Buffer.from(held, "base64"));
  }
  if (act.outside) symlinkSync(act.outside, into);
  if (act.hangs) continue;
  if (act.refused) { result.isError = true; delete result.structuredContent; }
  if (act.big) result.padding = "x".repeat(act.big);
  if (act.at?.[message.params?.arguments?.procedure]) result.padding = "x".repeat(act.at[message.params.arguments.procedure]);
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: message.id, result }) + "\n" + (act.behind ?? ""));
}
"""
HARNESS = """
import { readFileSync } from "node:fs";
const [, , driver, optionsPath, ...args] = process.argv;
const { main } = await import(driver);
process.exit(await main(args, JSON.parse(readFileSync(optionsPath, "utf8"))));
"""


class Ran:
    def __init__(self, proc: subprocess.CompletedProcess[bytes], log: list[dict[str, Any]], left: list[str]) -> None:
        self.code, self.out, self.err, self.log, self.left = proc.returncode, proc.stdout, proc.stderr.decode(), log, left

    @property
    def asked(self) -> list[dict[str, Any]]:
        return [entry["asked"] for entry in self.log if "asked" in entry]


@pytest.fixture
def node(request: pytest.FixtureRequest) -> str:
    """The Node the test runs under. The reason of a skip names the test, since a summary of skips names a line alone."""
    found = shutil.which("node")
    if found is None:
        said = f"{request.node.name} NOT RUN: no Node on this machine"
        if os.environ.get("CI"):
            pytest.fail(f"{said}, and CI does not leave the driver of REA untested")
        pytest.skip(said)
    return found


@pytest.fixture
def drive(node: str, tmp_path: Path) -> Any:
    (tmp_path / "fake.mjs").write_text(FAKE, encoding="utf-8")
    (tmp_path / "harness.mjs").write_text(HARNESS, encoding="utf-8")

    def run(data: bytes = ELF, args: tuple[str, ...] = ("binary_overview", "0"), strangers: dict[str, str] | None = None, deadline: int = 20_000,
            server: list[str] | None = None, states: dict[str, str] | None = None, parent: int = 4242, hold: bool = False,
            clocks: dict[str, int] | None = None, **plan: Any) -> Ran:
        """One run. `strangers` are the made-up processes by number and program, `states` the ones whose program cannot be read, by
        number and state; `parent` is who started the driver; `hold` leaves its standard input open behind `data`."""
        root, proc = tmp_path / "root", tmp_path / "proc"
        for folder in (root, proc):
            shutil.rmtree(folder, ignore_errors=True)
            folder.mkdir()
        for pid, program in (strangers or {}).items():
            (proc / pid).mkdir()
            (proc / pid / "exe").symlink_to(program)
        for pid, state in (states or {}).items():
            (proc / pid).mkdir()
            (proc / pid / "stat").write_text(f"{pid} (a name) with) brackets) {state} 1 1 1", encoding="utf-8")
        log = tmp_path / "log.jsonl"
        log.write_text("", encoding="utf-8")
        (tmp_path / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
        options = {"server": server or [node, str(tmp_path / "fake.mjs"), str(tmp_path / "plan.json"), str(log)], "proc": str(proc),
                   "root": str(root), "deadline": deadline, "parent": parent, **(clocks or {})}
        (tmp_path / "options.json").write_text(json.dumps(options), encoding="utf-8")
        command = [node, str(tmp_path / "harness.mjs"), str(DRIVER), str(tmp_path / "options.json"), *args]
        env = {"PATH": os.environ["PATH"], "JAVA_HOME": "/opt/java/openjdk", "KNIGHT_SECRET": "no", "NODE_OPTIONS": ""}
        if hold:
            with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env) as held:
                assert held.stdin is not None and held.stdout is not None and held.stderr is not None
                try:
                    held.stdin.write(data)
                    held.stdin.flush()
                    held.wait(timeout=60)
                finally:
                    held.kill()
                done = subprocess.CompletedProcess(command, held.returncode, held.stdout.read(), held.stderr.read())
        else:
            done = subprocess.run(command, input=data, capture_output=True, timeout=60, check=False, env=env)
        entries = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        return Ran(done, entries, sorted(p.name for p in root.iterdir()))

    return run


def _exits() -> dict[str, int]:
    text = DRIVER.read_text(encoding="utf-8")
    block = text[text.index("export const EXIT = "):]
    rows = re.findall(r'^  "?([^":\n]+)"?: ([0-9]+),$', block[:block.index("});")], re.M)
    return {kind: int(code) for kind, code in rows}


def _refused(ran: Ran, kind: str) -> None:
    """The one form of a refusal: its own exit code, its fixed words, and not a byte on standard output."""
    assert (ran.code, ran.out, ran.err) == (_exits()[kind], b"", f"rea driver: {kind}\n")
    assert ran.left == [], "the run left its folder behind"


# --- one question, one answer ----------------------------------------------------------------------------------------


def test_the_line_and_the_two_answers_are_what_the_parser_reads(drive: Any) -> None:
    ran = drive()
    assert (ran.code, ran.err) == (0, ""), ran.err
    line, _, body = ran.out.partition(b"\n")
    (record,) = parse.rea_evidence_v1(ran.out)
    assert record == {"action": "binary_overview", "format": "elf", "arch": "x86_64", "backend": "ghidra", "procedures": 12, "strings": 34,
                      "segments": 3, "coverage": "unknown", "asked": [], "next": None, "artifact_sha256": hashlib.sha256(ELF).hexdigest(),
                      "answer_sha256": hashlib.sha256(body).hexdigest(), "answer_bytes": len(body)}
    assert json.loads(line) == record and tuple(json.loads(line)) == parse.REA_KEYS
    # The two answers stand as REA wrote them, one on each line.
    opened, told, end = body.split(b"\n")
    assert end == b"" and [json.loads(answer)["id"] for answer in (opened, told)] == [2, 3]
    parse.rea_check([record], hashlib.sha256(ELF).hexdigest(), "binary_overview")


def test_the_driver_asks_the_two_tools_alone_declares_nothing_and_sends_no_progress_token(drive: Any) -> None:
    ran = drive()
    greeting, ready, opening, question = ran.asked
    assert greeting["params"]["capabilities"] == {} and ready == {"jsonrpc": "2.0", "method": "notifications/initialized"}
    (opened,) = [entry for entry in ran.log if "opened" in entry]
    assert opening["params"] == {"name": "open_binary", "arguments": {"path": opened["path"], "provider_id": "ghidra"}}
    assert question["params"] == {"name": "binary_overview", "arguments": {}}
    assert "progressToken" not in json.dumps(ran.asked) and "_meta" not in json.dumps(ran.asked)
    # The file REA opened holds the handed bytes, only to be read, and its folder is gone.
    assert (opened["opened"], opened["mode"]) == (hashlib.sha256(ELF).hexdigest(), 0o400) and ran.left == []
    # REA gets the settings it needs by name, and nothing else of the driver's surroundings.
    assert ran.log[0]["env"] == ["HOME", "JAVA_HOME", "PATH", "TMPDIR"]


@pytest.mark.parametrize("said, word", [("elf", "elf"), ("pe", "pe"), ("mach-o", "macho"), ("mach-o-universal", "macho"), ("uimage", "other"), ("raw-binary", "other")])
def test_reas_words_for_a_format_become_the_parsers(drive: Any, said: str, word: str) -> None:
    ran = drive(file={"format": said})
    assert parse.rea_evidence_v1(ran.out)[0]["format"] == word


@pytest.mark.parametrize("said, word", [("x86", "x86"), ("x86_64", "x86_64"), ("arm64", "arm64"), ("arm", "arm"), ("arm64_32", "other"), ("6502", "other"), (None, "unknown")])
def test_reas_words_for_an_architecture_become_the_parsers(drive: Any, said: str | None, word: str) -> None:
    assert parse.rea_evidence_v1(drive(file={"architecture": said}).out)[0]["arch"] == word
    if said is None:
        assert parse.rea_evidence_v1(drive(fileWithout=["architecture"]).out)[0]["arch"] == word


def test_a_segment_list_that_is_left_out_is_null_and_its_count_alone_is_enough(drive: Any) -> None:
    # Ghidra always gives a list, so with it none means the file was not loaded.
    _refused(drive(toldWithout=["segments", "segment_count"]), "an answer of another shape")
    assert parse.rea_evidence_v1(drive(toldWithout=["segments"]).out)[0]["segments"] == 3
    assert parse.rea_evidence_v1(drive(toldWithout=["segment_count"]).out)[0]["segments"] == 3
    _refused(drive(told={"segment_count": 4}), "an answer of another shape")


def test_an_answer_of_an_engine_nobody_asked_for_ends_the_run(drive: Any) -> None:
    # The driver asks for Ghidra by name. Failed before: another one's answer was kept, by a looser rule.
    _refused(drive(provider={"id": "radare2"}), "an answer of another shape")
    _refused(drive(provider={"id": "radare2"}, toldWithout=["segments", "segment_count"]), "an answer of another shape")
    # REA names its own piece of work first and the engine behind it. An overview that names no engine behind it is none of Ghidra's.
    alone = {"provider": {"id": "ghidra"}, "normalized_result": {"segments": [], "procedure_count": 1, "string_count": 1, "inventory_coverage": {"discovery_coverage": "unknown"}}}
    _refused(drive(steps={"binary_overview": {"result": {"structuredContent": alone}}}), "an answer of another shape")


def test_the_programs_of_the_image_are_a_closed_list_and_no_shell_is_among_them(node: str) -> None:
    # Failed before: REA's own ps and prlimit were missing, seen in the image, so every run ended at "a program the image does not know".
    said = subprocess.run([node, "--input-type=module", "-e", f"import {{ KNOWN }} from {json.dumps(DRIVER.as_uri())}; console.log(JSON.stringify(KNOWN))"],
                          capture_output=True, text=True, timeout=30, check=True)
    known = json.loads(said.stdout)
    assert [name for name in known if not name.startswith(("/opt/java/openjdk/", "/opt/ghidra/"))] == ["/usr/local/bin/node", "/usr/bin/ps", "/usr/bin/prlimit"]
    assert {name.rpartition("/")[2] for name in known if name.startswith("/opt/")} == {"java", "jspawnhelper", "decompile", "demangler_gnu_v2_24", "demangler_gnu_v2_41"}


def test_reas_coverage_word_is_copied_so_the_parser_can_refuse_a_new_one(drive: Any) -> None:
    ran = drive(told={"inventory_coverage": {"scope": "provider_inventory", "discovery_coverage": "complete"}})
    assert ran.code == 0 and json.loads(ran.out.partition(b"\n")[0])["coverage"] == "complete"
    with pytest.raises(parse.ParseError, match="coverage is not one of the driver's words"):
        parse.rea_evidence_v1(ran.out)


def test_an_answer_that_holds_a_well_formed_line_is_never_the_line(drive: Any) -> None:
    good = drive().out.partition(b"\n")[0].decode()
    ran = drive(told={"document": good, "segments": [{"name": good, "start": "0x1", "end": "0x2", "length": 1}], "segment_count": 1, "string_count": 9})
    (record,) = parse.rea_evidence_v1(ran.out)
    assert record["strings"] == 9 and ran.out.count(b"\n") == 3


# --- what is refused before REA starts -------------------------------------------------------------------------------


# What the rule's refusals are called here, by the exit code the table gives them.
RULE = {6: "several programs", 7: "other programs inside", 8: "headers that are not what they say", 9: "no program"}


def _asked(node: str, folder: Path, files: list[bytes]) -> list[str | None]:
    """What the driver's own `refusal` says of each file, all in one start of Node."""
    script = folder / "refusal.mjs"
    script.write_text("import { readFileSync } from 'node:fs';\nconst { refusal } = await import(process.argv[2]);\n"
                      "console.log(JSON.stringify(JSON.parse(readFileSync(0, 'utf8')).map((hex) => refusal(Buffer.from(hex, 'hex')))));\n", encoding="utf-8")
    done = subprocess.run([node, str(script), str(DRIVER)], input=json.dumps([data.hex() for data in files]), capture_output=True, text=True,
                          timeout=60, check=True, env={"PATH": os.environ["PATH"]})
    said: list[str | None] = json.loads(done.stdout)
    return said


def test_the_driver_gives_every_file_of_the_one_table_the_answer_it_names(node: str, tmp_path: Path) -> None:
    # One rule, one table, three tools. Failed before: the driver asked a kernel collection's kind
    # alone, so an older kernel with its drivers, a core dump, an archive and a text that declares functions all reached REA.
    exits, said = _exits(), _asked(node, tmp_path, [case.data for case in CASES])
    assert {case.name: 0 if why is None else exits[why] for case, why in zip(CASES, said, strict=True)} == {case.name: case.rea for case in CASES}
    assert {case.rea for case in CASES} == {0, *RULE} and {code: exits[kind] for code, kind in RULE.items()} == {code: code for code in RULE}


def test_a_program_cut_short_is_refused_at_every_length(node: str, tmp_path: Path) -> None:
    # A header that names more than the file holds is no reason to stop with a fault, and none to go on.
    whole = [PLAIN, mac(wide=False), mac(big=True), table(PLAIN), table(PLAIN, wide=True)]
    cut = [data[:length] for data in whole for length in {*range(140), *range(1020, len(data)), len(data) - 1} if length < len(data.rstrip(b"\0"))]
    said = _asked(node, tmp_path, cut)
    assert len(said) > 300 and set(said) == {RULE[8], RULE[9]}
    assert _asked(node, tmp_path, [b"", b"M", b"MZ", b"\xca\xfe\xba", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"]) == [RULE[9]] * 6


@pytest.mark.parametrize("name", ["table of two", "older kernel with its drivers", "elf core dump", "table of one kernel collection",
                                  "a segment behind another's sections", "reversed table of two", "archive of object files", "text that declares a program"])
def test_a_file_the_rule_refuses_never_starts_rea(drive: Any, name: str) -> None:
    (case,) = [case for case in CASES if case.name == name]
    ran = drive(case.data)
    _refused(ran, RULE[case.rea])
    assert ran.log == [], "REA was started"


@pytest.mark.parametrize("name", ["elf", "windows", "mac", "mac, big-endian", "table of one, 64 bit"])
def test_a_file_of_one_program_reaches_rea(drive: Any, name: str) -> None:
    (case,) = [case for case in CASES if case.name == name]
    ran = drive(case.data)
    assert ran.code == 0 and ran.log, ran.err


def _identify() -> ModuleType:
    spec = importlib.util.spec_from_file_location("identify_for_rea", ROOT / "containers/re-identify" / "identify.py")
    assert spec is not None and spec.loader is not None
    module, before = importlib.util.module_from_spec(spec), sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = before
    return module


@pytest.mark.parametrize("args", [(), ("binary_overview",), ("list_strings", "0"), ("open_binary", "0"), ("run_program", "0"), ("binary_overview", "x"), ("--help", "0"),
                                  ("binary_overview", "0", "0"), ("binary_overview", "00"), ("binary_overview", "-1"), ("binary_overview", "0x10"), ("functions", "1e3"),
                                  ("functions", str(2**64)), ("binary_overview", "4096"), ("whole_program", "4096"), ("look_for", "1"), ("program_file", "1"),
                                  ("one_address", "0"), ("constructor", "0"), ("__proto__", "0")], ids=lambda args: "-".join(args) or "none")
def test_a_dynamic_tool_name_or_any_other_word_is_refused_by_the_driver(drive: Any, args: tuple[str, ...]) -> None:
    ran = drive(args=args)
    _refused(ran, "usage")
    assert ran.log == []


def test_no_input_and_too_much_of_it_are_refused_before_rea_starts(drive: Any) -> None:
    for data, kind in ((b"", "no input"), (bytes(wire.MAX_INPUT + 1), "input over its cap")):
        ran = drive(data)
        _refused(ran, kind)
        assert ran.log == []


# --- nothing is printed when the call fails --------------------------------------------------------------------------

REQUEST = '{"jsonrpc":"2.0","id":77,"method":"%s","params":{}}'
STEPS = ("initialize", "open_binary", "binary_overview")


@pytest.mark.parametrize("step", STEPS)
@pytest.mark.parametrize("line", [REQUEST % "sampling/createMessage", REQUEST % "roots/list", REQUEST % "elicitation/create", REQUEST % "ping",
                                  '{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"x"}}',
                                  '{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":1,"progress":1}}',
                                  '{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}'],
                         ids=["sampling", "roots", "elicitation", "ping", "log", "progress", "list-changed"])
def test_a_server_that_asks_or_tells_the_driver_anything_gets_no_line(drive: Any, step: str, line: str) -> None:
    ran = drive(steps={step: {"lines": [line]}})
    _refused(ran, "REA asked or told something")
    assert "77" not in json.dumps([message.get("id") for message in ran.asked]), "the driver answered the server"


@pytest.mark.parametrize("step", STEPS)
@pytest.mark.parametrize("line", ["", "not json", "[]", "null", '{"id":"$ID","result":{}}', '{"jsonrpc":"1.0","id":"$ID","result":{}}', '{"jsonrpc":"2.0","id":99,"result":{}}',
                                  '{"jsonrpc":"2.0","result":{}}', '{"jsonrpc":"2.0","id":"$ID"}', '{"jsonrpc":"2.0","id":"$ID","result":{},"error":{}}',
                                  '{"jsonrpc":"2.0","id":"$ID",\n"result":{}}', '\ufeff{"jsonrpc":"2.0","id":"$ID","result":{}}'],
                         ids=["empty", "text", "list", "null", "no-version", "version-1", "another-id", "no-id", "no-answer", "both", "a-line-feed-inside", "byte-order-mark"])
def test_a_message_that_is_not_the_protocols_ends_the_run(drive: Any, step: str, line: str) -> None:
    _refused(drive(steps={step: {"lines": [line], "instead": True}}), "a message that is not the protocol's")


def test_a_second_answer_to_one_question_ends_the_run(drive: Any) -> None:
    again = '{"jsonrpc":"2.0","id":"$ID","result":{"protocolVersion":"2025-11-25"}}'
    _refused(drive(steps={"initialize": {"lines": [again]}}), "a message that is not the protocol's")


@pytest.mark.parametrize("step", ["open_binary", "binary_overview"])
def test_a_call_rea_refuses_gives_no_line(drive: Any, step: str) -> None:
    _refused(drive(steps={step: {"also": {"isError": True}}}), "REA refused the call")
    _refused(drive(steps={step: {"lines": ['{"jsonrpc":"2.0","id":"$ID","error":{"code":-32602,"message":"Tool not found"}}'], "instead": True}}), "REA refused the call")


@pytest.mark.parametrize("step", STEPS)
@pytest.mark.parametrize("code", [0, 1])
def test_a_rea_that_ends_early_gives_no_line(drive: Any, step: str, code: int) -> None:
    _refused(drive(steps={step: {"exit": code}}), "REA did not run to the end")


def test_a_rea_that_cannot_be_started_gives_no_line(drive: Any) -> None:
    _refused(drive(server=["/nonexistent/node", "mcp"]), "REA did not run to the end")


@pytest.mark.parametrize("step", STEPS)
def test_a_rea_that_says_nothing_is_ended_at_the_deadline(drive: Any, step: str) -> None:
    _refused(drive(deadline=1500, steps={step: {"silent": True}}), "deadline")


@pytest.mark.parametrize("plan", [
    {"steps": {"initialize": {"result": {"protocolVersion": "2024-11-05"}}}},
    {"steps": {"open_binary": {"result": {"content": []}}}},
    {"steps": {"open_binary": {"result": {"structuredContent": {"result": None}}}}},
    {"steps": {"binary_overview": {"result": {"structuredContent": {"provider": {"id": "ghidra"}}}}}},
    {"provider": {"id": None}}, {"file": {"format": 7}}, {"file": {"format": "ELF 64\nbit"}}, {"file": {"architecture": ["x86"]}},
    {"told": {"procedure_count": -1}}, {"told": {"procedure_count": 1.5}}, {"told": {"string_count": "34"}}, {"told": {"string_count": 2**31}},
    {"toldWithout": ["procedure_count"]}, {"told": {"segments": 3}}, {"told": {"inventory_coverage": None}},
    {"told": {"inventory_coverage": {"discovery_coverage": "every function was found"}}},
], ids=["another-protocol", "no-structure", "no-file", "no-overview", "no-engine", "format-a-number", "format-with-a-break", "arch-a-list", "below-zero", "a-part",
        "count-as-text", "past-the-range", "no-count", "segments-a-number", "no-coverage", "coverage-a-sentence"])
def test_an_answer_of_another_shape_gives_no_line(drive: Any, plan: dict[str, Any]) -> None:
    _refused(drive(**plan), "an answer of another shape")


def test_the_hash_is_of_the_handed_bytes_and_reas_word_for_another_ends_the_run(drive: Any) -> None:
    _refused(drive(file={"sha256": "ab" * 32}), "another file's answer")
    _refused(drive(fileWithout=["sha256"]), "another file's answer")


def test_two_answers_past_the_cap_together_give_no_line(drive: Any) -> None:
    most = parse.REA_MAX_ANSWER
    _refused(drive(steps={"open_binary": {"flood": most}}), "answer over its cap")
    # Each alone is under it.
    half = "x" * (most // 2)
    _refused(drive(steps={"open_binary": {"also": {"content": [{"type": "text", "text": half}]}}, "binary_overview": {"also": {"content": [{"type": "text", "text": half}]}}}),
             "answer over its cap")
    ran = drive(steps={"open_binary": {"also": {"content": [{"type": "text", "text": "x" * (most - 8192)}]}}})
    assert ran.code == 0 and parse.rea_evidence_v1(ran.out)[0]["answer_bytes"] <= most


def test_reas_log_is_dropped_and_a_flood_of_it_ends_the_run(drive: Any) -> None:
    assert (drive(steps={"open_binary": {"stderr": 4096}}).code, drive(steps={"open_binary": {"stderr": 4096}}).err) == (0, "")
    _refused(drive(steps={"open_binary": {"stderr": 9 * 1024 * 1024, "silent": False}, "binary_overview": {"silent": True}}), "standard error over its cap")


STRANGER = "a program the image does not know"


def test_a_program_the_image_does_not_know_fails_the_run(drive: Any) -> None:
    known = {"20": "/usr/local/bin/node", "21": "/opt/java/openjdk/bin/java", "22": "/opt/ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/decompile"}
    assert drive(strangers=known).code == 0
    for program in ("/tmp/knight-rea-x/artifact", "/bin/sh", "/usr/bin/gdb", "/opt/java/openjdk/bin/java (deleted)", "/usr/local/bin/knight-wrapper"):
        _refused(drive(strangers={**known, "23": program}), STRANGER)


def test_the_wrapper_that_hides_itself_is_let_through_as_the_drivers_parent_alone(drive: Any) -> None:
    # The wrapper makes itself undumpable, so Linux shows its program to nobody of its user. Failed before: every run
    # under it would have ended here.
    assert drive(states={"1": "S"}, parent=1).code == 0
    # Process 1 is no wrapper of the driver's when something else started it, and no other process is let through unread.
    _refused(drive(states={"1": "S"}, parent=7), STRANGER)
    _refused(drive(states={"1": "S", "23": "S"}, parent=1), STRANGER)
    _refused(drive(states={"23": "R"}, parent=23), STRANGER)


@pytest.mark.parametrize("state, code", [("Z", 0), ("X", 0), ("S", 18), ("R", 18), ("D", 18)])
def test_a_process_with_no_program_passes_only_when_it_has_ended(drive: Any, state: str, code: int) -> None:
    assert drive(states={"23": state}).code == code == (0 if state in "ZX" else _exits()[STRANGER])


@pytest.mark.parametrize("then, passes", [("Z", True), ("gone", True), ("S", False)])
def test_a_process_that_is_just_ending_is_looked_at_once_more(node: str, tmp_path: Path, then: str, passes: bool) -> None:
    # Linux drops a process's program before its state says that it ended. The change is made inside the
    # driver's own wait, so the test rests on no clock. Without the second look the first two are refused.
    script, held = tmp_path / "again.mjs", tmp_path / "proc" / "23"
    held.mkdir(parents=True)
    (held / "stat").write_text("23 (java) S 1 1 1", encoding="utf-8")
    script.write_text("import { rmSync, writeFileSync } from 'node:fs';\nconst [driver, proc, then] = process.argv.slice(2);\nconst { look } = await import(driver);\n"
                      "let waits = 0;\nAtomics.wait = () => {\n  waits += 1;\n  if (then === 'gone') rmSync(`${proc}/23`, { recursive: true });\n"
                      "  else writeFileSync(`${proc}/23/stat`, `23 (java) ${then} 1 1 1`);\n  return 'timed-out';\n};\n"
                      "let why = null;\ntry { look(proc, [], 4242); } catch (error) { why = error.message; }\n"
                      "console.log(JSON.stringify({ waits, why }));\n", encoding="utf-8")
    done = subprocess.run([node, str(script), str(DRIVER), str(tmp_path / "proc"), then], capture_output=True, text=True, timeout=60, check=True,
                          env={"PATH": os.environ["PATH"]})
    assert json.loads(done.stdout) == {"waits": 1, "why": None if passes else STRANGER}


def test_a_stranger_that_is_there_only_while_the_call_runs_fails_the_run(drive: Any, tmp_path: Path) -> None:
    _refused(drive(steps={"open_binary": {"stranger": str(tmp_path / "proc" / "23")}}), STRANGER)


def test_what_rea_writes_right_behind_its_last_answer_ends_the_run(drive: Any) -> None:
    for behind in ('{"jsonrpc":"2.0","method":"notifications/message","params":{}}\n', "half a line"):
        _refused(drive(steps={"binary_overview": {"behind": behind}}), "a message that is not the protocol's")


def test_an_input_that_never_ends_is_ended_at_the_deadline(drive: Any) -> None:
    ran = drive(hold=True, deadline=1500)
    _refused(ran, "deadline")
    assert ran.log == []


def test_what_rea_started_is_ended_with_it(drive: Any) -> None:
    for plan, code in (({}, 0), ({"binary_overview": {"exit": 1}}, _exits()["REA did not run to the end"])):
        ran = drive(steps={"initialize": {"helper": True}, **plan})
        (helper,) = [entry["helper"] for entry in ran.log if "helper" in entry]
        assert ran.code == code
        for _ in range(100):
            try:
                state = Path(f"/proc/{helper}/stat").read_text(encoding="latin-1").rpartition(")")[2].split()[0]
            except OSError:
                break
            if state == "Z":
                break
            time.sleep(0.05)
        else:
            os.kill(helper, 9)
            pytest.fail("a process REA started ran on behind the driver")


def test_a_line_that_comes_a_byte_at_a_time_is_kept_in_one_buffer(node: str, tmp_path: Path) -> None:
    # Failed before: each piece was kept as it came, with all that stands behind a piece, and cost far past the cap.
    script = tmp_path / "held.mjs"
    script.write_text("const { Held } = await import(process.argv[2]);\nconst held = new Held();\nconst cap = 300000;\nlet most = 0;\n"
                      "for (let n = 0; n < 200000; n += 1) { if (!held.add(Buffer.from([97 + (n % 26)]), cap)) process.exit(3); most = Math.max(most, held.room); }\n"
                      "const line = held.take();\nconst right = line.every((byte, n) => byte === 97 + (n % 26));\n"
                      "const full = held.add(Buffer.alloc(cap), cap);\nconst over = held.add(Buffer.alloc(1), cap);\n"
                      "console.log(JSON.stringify({ length: line.length, right, most, full, over, room: held.room }));\n", encoding="utf-8")
    done = subprocess.run([node, str(script), str(DRIVER)], capture_output=True, text=True, timeout=60, check=True, env={"PATH": os.environ["PATH"]})
    assert json.loads(done.stdout) == {"length": 200_000, "right": True, "most": 262_144, "full": True, "over": False, "room": 300_000}


# --- the driver's own text -------------------------------------------------------------------------------------------


def test_each_refusal_has_an_exit_code_of_its_own() -> None:
    exits = _exits()
    assert len(exits) == 19 and len(set(exits.values())) == len(exits)
    # 0 is an answer, 1 is Node's own end, 123 and 125 to 127 are the wrapper's and the container's.
    assert not set(exits.values()) & {0, 1, wire.INPUT_REFUSED, 125, 126, 127} and max(exits.values()) < 100
    text = DRIVER.read_text(encoding="utf-8")
    used = set(re.findall(r'(?:Refused|stop)\("([^"]+)"', text)) | {"a fault of the driver's own", "answer over its cap", "a message that is not the protocol's"}
    used |= set(re.findall(r'^  [a-z]+: "([a-z ]+)",$', text[text.index("const REFUSED = "):text.index("export function refusal")], re.M))
    assert used == set(exits), "a refusal with no code, or a code nothing uses"
    # What the two drivers share means the same in both. re-identify has a record for a file of several programs, where this driver
    # refuses one, so 6 is this driver's alone, and no other ending of re-identify may take it.
    shared = {"usage": "usage", "no input": "no input", "deadline": "deadline",
              "other programs inside": "kernel collection", "headers that are not what they say": "read in part", "no program": "another kind",
              "answer over its cap": "output over its cap"}
    theirs = _identify().EXIT
    assert {kind: exits[kind] for kind in shared} == {kind: theirs[name] for kind, name in shared.items()}
    assert exits["several programs"] == 6 and 6 not in theirs.values()


def test_knight_has_words_for_each_ending_of_the_driver_and_for_no_other() -> None:
    assert set(parse.REA_ENDINGS) == set(_exits().values())
    # The three the rule of one program gives read as they do for re-identify and Ghidra: a file nobody looked at.
    assert all("was not looked at" in parse.REA_ENDINGS[code] for code in RULE)
    assert parse.rea_ending(True) is None and parse.rea_ending(1) is None and parse.rea_ending("7") is None


def test_the_driver_loads_the_standard_library_alone_and_names_no_network_and_no_other_tool() -> None:
    text = DRIVER.read_text(encoding="utf-8")
    imported = set(re.findall(r'from "([^"]+)"', text))
    assert imported == {"node:child_process", "node:crypto", "node:fs", "node:path", "node:url", "./questions.mjs"}
    table = (DRIVER.parent / "questions.mjs").read_text(encoding="utf-8")
    assert not re.search(r"^import |import\(|require\(", table, re.M) and "process" not in "\n".join(line for line in table.splitlines() if not line.lstrip().startswith("//")), "the table holds words and one function"
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith(("//", "*", "/*")))
    for name in ("import(", "require(", "eval(", "Function(", "fetch(", "node:net", "node:http", "node:dns", "WebSocket", "execSync", "shell"):
        assert name not in code, name
    # The two of the opening by name, and what the table holds; nothing else is ever asked.
    assert re.findall(r'call\("?([a-z_]+)"?,', code) == ["open_binary", "binary_overview"] and code.count('rea.ask("tools/call"') == 2
    assert 'rea.ask("tools/call", { name: said.question, arguments: given }' in code and "(action === UNPACK ? UNPACKING : QUESTIONS[action]).map(([question, inputs])" in code
    # The one place that reads the surroundings hands on named settings alone.
    assert code.count("process.env") == 1 and "settings(process.env, home, temporary)" in code


def test_the_drivers_caps_are_the_parsers_and_the_wires() -> None:
    text = DRIVER.read_text(encoding="utf-8")
    held = {name: math.prod(int(part) for part in value.split("*")) for name, value in re.findall(r"^export const (MAX_[A-Z_]+) = ([0-9 *]+);", text, re.M)}
    assert held == {"MAX_INPUT": wire.MAX_INPUT, "MAX_LINE": parse.REA_MAX_LINE, "MAX_ANSWER": parse.REA_MAX_ANSWER, "MAX_PIECES": parse.REA_MAX_PIECES,
                    "MAX_PIECE_BYTES": parse.REA_MAX_PIECE_BYTES}


# --- the questions of the table --------------------------------------------------------------------------------------


def _said(ran: Ran) -> dict[str, tuple[int, int, int, int]]:
    """What the line says came of each question: answered, refused, over, unasked. Read by the parser, so the whole form is held."""
    assert ran.code == 0, ran.err
    (record,) = parse.rea_evidence_v1(ran.out)
    return {row["question"]: (row["answered"], row["refused"], row["over"], row["unasked"]) for row in record["asked"]}


def _calls(ran: Ran) -> list[tuple[str, dict[str, Any]]]:
    return [(message["params"]["name"], message["params"]["arguments"]) for message in ran.asked if message["method"] == "tools/call"]


ROWS = [{"address": "0x2000", "name": "b"}, {"address": "0x1000", "name": "a"}, {"address": "EXTERNAL:00000001", "name": "malloc"}, {"address": "0x3000", "name": "c"}]


@pytest.mark.parametrize("action", ["whole_program", "look_for"])
def test_every_question_of_an_action_is_asked_and_its_answer_stands_behind_the_line(drive: Any, action: str) -> None:
    ran = drive(args=(action, "0"))
    said = _said(ran)
    assert tuple(said) == parse.REA_QUESTIONS[action] and all(row[0] >= 1 and row[1:] == (0, 0, 0) for row in said.values())
    names = [name for name, _ in _calls(ran)]
    assert names[:2] == ["open_binary", "binary_overview"] and list(dict.fromkeys(names[2:])) == list(said)
    line, _, body = ran.out.partition(b"\n")
    assert json.loads(line)["action"] == action and body.count(b"\n") == len(names)


def test_functions_asks_each_function_rea_listed_in_the_order_of_its_address_and_no_imported_one(drive: Any) -> None:
    ran = drive(args=("functions", "0"), rows=ROWS)
    assert _said(ran) == {"list_procedures": (1, 0, 0, 0), "analyze_function": (3, 0, 0, 0), "inspect_native_api": (3, 0, 0, 0),
                          "inspect_procedure_hardware_instructions": (3, 0, 0, 0)}
    assert [given["procedure"] for name, given in _calls(ran) if name == "analyze_function"] == ["0x1000", "0x2000", "0x3000"]
    assert {given["hardware_architecture"] for name, given in _calls(ran) if name.endswith("hardware_instructions")} == {"x86_64"}
    # From the one the call names on, so a program too large for one call is gone through in several.
    later = drive(args=("functions", str(0x2000)), rows=ROWS)
    assert [given["procedure"] for name, given in _calls(later) if name == "analyze_function"] == ["0x2000", "0x3000"]


def test_functions_left_for_want_of_room_are_whole_ones_and_the_line_names_the_first(drive: Any) -> None:
    # Each function is asked everything before the next one's turn, so another call goes on where this one ended.
    most = parse.REA_MAX_ANSWER
    ran = drive(args=("functions", "0"), rows=ROWS, steps={"analyze_function": {"big": most // 2 - 32 * 1024}})
    (record,) = parse.rea_evidence_v1(ran.out)
    asked = [(name, given["procedure"]) for name, given in _calls(ran) if "procedure" in given]
    each = ["analyze_function", "inspect_native_api", "inspect_procedure_hardware_instructions"]
    assert asked == [(name, place) for place in ("0x1000", "0x2000") for name in each if (name, place) in asked] and ("analyze_function", "0x2000") in asked
    # The second was cut, so it is the one to begin at.
    assert record["next"] == "0x2000" and record["asked"][1] == {"question": "analyze_function", "answered": 2, "refused": 0, "over": 0, "unasked": 1}
    assert drive(args=("functions", "0"), rows=ROWS).out.partition(b"\n")[0].count(b'"next":null') == 1


FIVE = [{"address": f"0x{n}000", "name": "f"} for n in range(1, 6)]


def _chain(drive: Any, **plan: Any) -> list[tuple[dict[str, Any], list[str]]]:
    """The calls of `functions` one after the other, each from where the one before it ended: the record of each and the functions whose code came."""
    ran, at = [], 0
    while len(ran) < 8:
        now = drive(args=("functions", str(at)), rows=FIVE, **plan)
        (record,) = parse.rea_evidence_v1(now.out)
        asked = [given["procedure"] for name, given in _calls(now) if name == "analyze_function"]
        ran.append((record, asked))
        if record["next"] is None:
            return ran
        assert int(record["next"], 16) > at, "a chain that never ends"
        at = int(record["next"], 16)
    raise AssertionError("a chain that never ends")


def _code(record: dict[str, Any]) -> dict[str, int]:
    return {key: record["asked"][1][key] for key in ("answered", "over", "unasked")}


def test_a_function_whose_answer_did_not_fit_in_what_was_left_is_the_one_the_next_call_begins_with(drive: Any) -> None:
    # Failed before: the first call passed the second function over and went on, the line named a later one, and no call ever brought its code.
    at = {"0x1000": parse.REA_MAX_ANSWER - 110 * 1024, "0x2000": 200 * 1024, "0x4000": 60 * 1024}
    (first, asked), (second, rest) = _chain(drive, steps={"analyze_function": {"at": at}})
    assert first["next"] == "0x2000" and _code(first) == {"answered": 1, "over": 1, "unasked": 3} and asked == ["0x1000", "0x2000"]
    assert rest == ["0x2000", "0x3000", "0x4000", "0x5000"] and _code(second) == {"answered": 4, "over": 0, "unasked": 1} and second["next"] is None


def test_a_function_too_large_for_any_call_is_passed_over_by_the_call_that_begins_with_it_and_counted(drive: Any) -> None:
    # Two of them, one behind the other: the chain ends, and each has a call of its own that says so.
    ran = _chain(drive, steps={"analyze_function": {"at": {"0x2000": parse.REA_MAX_ANSWER, "0x3000": parse.REA_MAX_ANSWER}}})
    assert [(record["next"], _code(record)["over"]) for record, _ in ran] == [("0x2000", 1), ("0x3000", 2), (None, 1)]
    assert [asked for _, asked in ran] == [["0x1000", "0x2000"], ["0x2000", "0x3000"], ["0x3000", "0x4000", "0x5000"]]


def test_a_call_that_begins_in_the_middle_counts_the_functions_before_it_as_not_asked(drive: Any) -> None:
    # Failed before: a call from the last function on read as one of the whole program, with nothing left out.
    each = ("analyze_function", "inspect_native_api", "inspect_procedure_hardware_instructions")
    for at, asked in ((0, 5), (0x1000, 5), (0x4001, 1), (0x5000, 1), (0x9000, 0)):
        said = _said(drive(args=("functions", str(at)), rows=FIVE))
        assert {name: said[name] for name in each} == dict.fromkeys(each, (asked, 0, 0, 5 - asked)), at


def test_a_function_that_takes_all_the_time_is_passed_over_by_the_next_call(drive: Any) -> None:
    # Begun again it would take all the time again, and nothing behind it would ever be reached.
    ran = drive(args=("functions", "0"), rows=ROWS, clocks={"late": 3000}, steps={"analyze_function": {"silent": True}})
    (record,) = parse.rea_evidence_v1(ran.out)
    assert record["asked"][1] == {"question": "analyze_function", "answered": 0, "refused": 0, "over": 1, "unasked": 2} and record["next"] == "0x2000"


def test_a_flood_of_answers_too_large_to_keep_ends_the_asking_and_loses_nothing_that_came(drive: Any) -> None:
    # Failed before: past 256 MiB thrown away the whole run was refused.
    ran = drive(args=("whole_program", "0"), steps={"list_strings": {"flood": 300 * 1024 * 1024}})
    said, order = _said(ran), parse.REA_QUESTIONS["whole_program"]
    at = order.index("list_strings")
    assert [said[name] for name in order[:at]] == [(1, 0, 0, 0)] * at and said["list_strings"] == (0, 0, 1, 0) and said["list_names"] == (0, 0, 0, 1)


def test_an_address_the_binary_made_up_never_reaches_rea_as_an_input(drive: Any) -> None:
    bad = ["0x1000 --run", "0X1000", "0x", "main", "0x" + "1" * 17, "", None, 4096, {"a": 1}]
    ran = drive(args=("functions", "0"), rows=[*({"address": one, "name": "x"} for one in bad), "text", None, {"address": "0x1000", "name": "a"}])
    assert [given["procedure"] for name, given in _calls(ran) if name == "analyze_function"] == ["0x1000"]


def test_a_program_whose_functions_rea_did_not_list_says_how_many_were_not_asked_about(drive: Any) -> None:
    ran = drive(args=("functions", "0"), steps={"list_procedures": {"refused": True}})
    assert _said(ran) == {"list_procedures": (0, 1, 0, 0), "analyze_function": (0, 0, 0, 12), "inspect_native_api": (0, 0, 0, 12),
                          "inspect_procedure_hardware_instructions": (0, 0, 0, 12)}


def test_one_address_is_asked_about_as_the_call_names_it(drive: Any) -> None:
    ran = drive(args=("one_address", str(0x401000)))
    said = _said(ran)
    assert tuple(said) == parse.REA_QUESTIONS["one_address"] and all(row[0] >= 1 for row in said.values())
    asked = json.dumps([given for name, given in _calls(ran)][2:])
    assert asked.count('"0x401000"') == len(_calls(ran)) - 2


def test_a_refusal_of_reas_is_kept_as_one_and_the_next_question_is_asked(drive: Any) -> None:
    # As an error of the tool's, which is what a Windows question on a Linux file gets, and as one of the protocol's.
    ran = drive(args=("program_file", "0"), steps={"inspect_pe_imports": {"refused": True}, "inspect_go_binary": {"error": True}})
    said = _said(ran)
    assert said["inspect_pe_imports"] == said["inspect_go_binary"] == (0, 1, 0, 0) and said["inspect_file_strings"] == (1, 0, 0, 0)
    assert b'"isError":true' in ran.out and b'"code":-32602' in ran.out


def test_a_question_whose_processor_rea_did_not_name_is_said_not_to_have_been_asked(drive: Any) -> None:
    ran = drive(args=("functions", "0"), rows=ROWS, fileWithout=["architecture"])
    assert _said(ran)["inspect_procedure_hardware_instructions"] == (0, 0, 0, 3)


def test_a_question_that_builds_on_an_answer_gets_its_number_or_is_not_asked(drive: Any) -> None:
    ran = drive(args=("program_file", "0"))
    [given] = [given for name, given in _calls(ran) if name == "project_managed_application_graph"]
    number = "ev_" + hashlib.sha256(b"inspect_managed_artifact").hexdigest()
    assert given == {"managed_artifact": {"kind": "retained-evidence", "evidence_id": number}}
    for act in ({"refused": True}, {"result": {"content": [], "structuredContent": {"evidence_id": "ev_x", "normalized_result": {}}}}):
        ran = drive(args=("program_file", "0"), steps={"inspect_managed_artifact": act})
        assert _said(ran)["project_managed_application_graph"] == (0, 0, 0, 1)


@pytest.mark.parametrize("action", ["program_file", "other_file"])
def test_an_action_without_ghidra_never_opens_the_file_with_it_and_its_line_speaks_for_no_engine(drive: Any, action: str) -> None:
    ran = drive(args=(action, "0"))
    (record,) = parse.rea_evidence_v1(ran.out)
    assert "open_binary" not in [name for name, _ in _calls(ran)]
    assert (record["backend"], record["format"], record["arch"]) == ("none", "elf", "unknown") and record["procedures"] is record["strings"] is record["segments"] is None


def test_other_file_takes_a_file_that_is_no_program_and_program_file_does_not(drive: Any) -> None:
    package = b"PK\x03\x04" + bytes(60)
    _refused(drive(package, args=("program_file", "0")), "no program")
    ran = drive(package, args=("other_file", str(0x8000000)))
    (record,) = parse.rea_evidence_v1(ran.out)
    assert record["format"] == "other" and all(row["answered"] for row in record["asked"])
    # Each name a tool goes by leads to the handed bytes, and the place a firmware image is loaded at is the call's.
    named = [entry for entry in ran.log if "named" in entry]
    assert {entry["holds"] for entry in named} == {hashlib.sha256(package).hexdigest()}
    assert {Path(entry["named"]).name for entry in named} >= {"artifact", "artifact.apk", "artifact.deb", "artifact.whl", "artifact.evtx"}
    assert {given["base_address"] for name, given in _calls(ran) if name in ("inspect_firmware_mmio", "inspect_firmware_vector_table")} == {"0x8000000"}


def test_an_answer_larger_than_what_is_left_of_the_cap_is_counted_and_the_next_ones_still_come(drive: Any) -> None:
    ran = drive(args=("whole_program", "0"), steps={"list_strings": {"big": parse.REA_MAX_ANSWER}})
    said = _said(ran)
    assert said["list_strings"] == (0, 0, 1, 0) and said["list_names"] == (1, 0, 0, 0) and len(ran.out) < 1024 * 1024


def test_the_answers_together_never_pass_the_cap(drive: Any) -> None:
    third = parse.REA_MAX_ANSWER // 3
    ran = drive(args=("whole_program", "0"), steps={name: {"big": third} for name in ("list_procedures", "list_strings", "list_names")})
    said = _said(ran)
    assert (said["list_procedures"], said["list_strings"], said["list_names"]) == ((1, 0, 0, 0), (1, 0, 0, 0), (0, 0, 1, 0))
    assert said["analyze_swift_types"] == (1, 0, 0, 0)


def test_no_question_begins_after_its_time_and_what_came_before_is_kept(drive: Any) -> None:
    ran = drive(args=("whole_program", "0"), clocks={"asking": 0})
    assert _said(ran) == {name: (0, 0, 0, 1) for name in parse.REA_QUESTIONS["whole_program"]}


def test_a_question_rea_does_not_answer_in_time_is_counted_and_what_came_before_is_kept(drive: Any) -> None:
    ran = drive(args=("whole_program", "0"), clocks={"late": 3000}, steps={"list_strings": {"silent": True}})
    said, order = _said(ran), parse.REA_QUESTIONS["whole_program"]
    at = order.index("list_strings")
    assert [said[name] for name in order[:at]] == [(1, 0, 0, 0)] * at and said["list_strings"] == (0, 0, 1, 0)
    assert [said[name] for name in order[at + 1:]] == [(0, 0, 0, 1)] * (len(order) - at - 1)
    # The two questions the line is read from are not of the table: without them there is no line.
    _refused(drive(args=("whole_program", "0"), deadline=2000, clocks={"late": 500}, steps={"binary_overview": {"silent": True}}), "deadline")


def test_an_action_with_no_answer_at_all_prints_nothing(drive: Any) -> None:
    _refused(drive(args=("other_file", "0"), clocks={"asking": 0}), "no answer at all")


@pytest.mark.parametrize("act, kind", [({"lines": [REQUEST % "sampling/createMessage"]}, "REA asked or told something"), ({"exit": 1}, "REA did not run to the end"),
                                       ({"result": {"content": []}}, "an answer of another shape"), ({"result": []}, "an answer of another shape"),
                                       ({"lines": ["not json"]}, "a message that is not the protocol's")], ids=["asks", "ends", "no-structure", "no-object", "no-json"])
def test_what_ends_a_run_ends_it_in_a_question_of_the_table_too(drive: Any, act: dict[str, Any], kind: str) -> None:
    _refused(drive(args=("whole_program", "0"), steps={"list_names": act}), kind)
