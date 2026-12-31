#!/usr/local/bin/node
// Knight's driver of REA, run inside the confined REA image beside the binary it is asked about.
//
//     node driver.mjs ACTION ADDRESS      the file on standard input
//
// REA (npm rea-agents) is a Model Context Protocol (MCP) server that drives Ghidra and reads many kinds of file by itself. The
// driver is its one client. It reads the file, writes it to a file of its own, starts REA, and asks the questions questions.mjs
// holds for the action. The actions that look at code open the file with Ghidra first (open_binary) and ask for its overview
// (binary_overview). Then it prints one line of its own, a line feed, and REA's answers as they came, one on each line; unpack prints the
// files of the package behind them. src/knight/parse.py rea_evidence_v1 reads the line and hashes the answers, and rea_pieces_v1 those of
// unpack. ADDRESS is a whole number, 0 for none.
//
// What it holds to:
// - It asks what questions.mjs names and nothing else, whatever REA offers. Each of those questions only reads, but for two of
//   unpack that write a package's files into a folder of the call's own. REA's other tools, of which some run what they are given, are out of its reach.
// - No question is dropped without a word. The line counts, for each question of the action, how often REA answered, how often it
//   refused, how often an answer was larger than what was left of the cap or did not come in time, and how often it was not asked.
//   When functions were left, it names the one to begin at in another call. Functions before the one a call begins at were not asked about
//   either and are counted so, and the only function a chain of calls passes over is one a call began with and could not hold.
// - For every action but other_file and unpack, a file that holds more than one program is refused before REA starts, since REA would describe one and stay silent on the
//   rest, and so is one whose headers are not what they say and one that is no program (refusal). The rule stands in
//   tests/program_cases.py, with the one table of files that this driver, re-identify and Ghidra's entry are all held to.
//   other_file is for packages, firmware and records, so it takes any file, never starts Ghidra, and says so in its line.
// - It takes orders from no server. It declares no capability and asks for no progress messages, so REA has nothing to ask
//   of it and nothing to tell it. A request or a notification from REA ends the run.
// - REA's own end ends the run, but for unpack once both questions that write files are over. Of an application among the files REA is
//   asked more, and one made to crash it there costs those answers and never the files. The clocks stand still while the driver reads
//   the files, which REA's own limit of 256 MiB for a package bounds, and the profile's time holds the whole call.
// - It looks at who runs. Every process beside it must be a program this image is known to start (KNOWN); any other ends the
//   run, and so does one whose program cannot be read, but for the driver's own parent, Knight's wrapper, which hides itself
//   (look). This is a second look: the wall is that nothing in the container's writable folder can be executed.
// - Nothing is printed before the whole run has ended well. Each way to fail has an exit code of its own (EXIT) and fixed
//   words on standard error, never a word of REA's or of the binary's.
//
// The line is still the binary's word. REA, Ghidra and this driver share one user in one container, so a REA the binary has
// taken over could print a line of its own. The parser takes closed words, whole numbers and hashes from it, and Knight
// decides nothing more on it. artifact_sha256 is the hash of the bytes that were handed in, taken before REA starts.
//
// Standard library only. Read of REA 7.2.0 (src names in its package): contracts/openBinaryToolContract.js,
// contracts/toolOutputSchemaGroups.js, domain/binaryTargetTypes.js, domain/targetFormats.js, domain/evidence.js.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { closeSync, constants, existsSync, fstatSync, linkSync, lstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, readSync, readdirSync, readlinkSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { OF_ONE_PROGRAM, QUESTIONS, TAKES_ADDRESS, UNPACK, UNPACKING, WITH_GHIDRA, filled } from "./questions.mjs";

// An exit code for each ending, so Knight can tell them apart: the words on standard error end in sealed output. 3 to 10
// mean what they mean in re-identify. 1 is what Node itself ends with, and 125 to 127 are the container's.
export const EXIT = Object.freeze({
  "a fault of the driver's own": 2,
  usage: 3,
  "no input": 4,
  deadline: 5,
  "several programs": 6,
  "other programs inside": 7,
  "headers that are not what they say": 8,
  "no program": 9,
  "answer over its cap": 10,
  "input over its cap": 11,
  "REA did not run to the end": 12,
  "a message that is not the protocol's": 13,
  "REA asked or told something": 14,
  "REA refused the call": 15,
  "an answer of another shape": 16,
  "another file's answer": 17,
  "a program the image does not know": 18,
  "standard error over its cap": 19,
  "no answer at all": 20,
});

export const ACTIONS = Object.freeze([...Object.keys(QUESTIONS), UNPACK]);
export const MAX_INPUT = 64 * 1024 * 1024; // the most Knight hands a wrapped tool (src/knight/wire.py MAX_INPUT)
export const MAX_LINE = 8192; // parse.REA_MAX_LINE
export const MAX_ANSWER = 16 * 1024 * 1024; // parse.REA_MAX_ANSWER, all answers and their line feeds
const MAX_DROPPED = 256 * 1024 * 1024; // the most read, and thrown away, of answers larger than what is left of the cap
const LEAST_ROOM = 64 * 1024; // no question of the table is begun with less than this left of the cap
export const MAX_PIECES = 64; // parse.REA_MAX_PIECES, the files one call takes out of a package
export const MAX_PIECE_BYTES = 40 * 1024 * 1024; // parse.REA_MAX_PIECE_BYTES, all of them together
const MAX_WRITTEN = 256 * 1024 * 1024; // REA's own limit for all that comes out of one package
export const PROTOCOL = "2025-11-25";
const MAX_GREETING = 256 * 1024;
const MAX_STDERR = 8 * 1024 * 1024;
const DEADLINE_MS = 900_000; // the whole run; the profile's own limit is longer
const ASKING_MS = 700_000; // no question of the table is begun after this
const LATE_MS = 800_000; // the question that is still open then counts as one without an answer, and what came before it is kept
const LOOK_EVERY_MS = 250;

const NODE = "/usr/local/bin/node";
const JAVA = "/opt/java/openjdk";
const GHIDRA = "/opt/ghidra";
export const SERVER = Object.freeze([NODE, "/opt/rea/node_modules/rea-agents/scripts/rea.mjs", "mcp"]);
// Java starts its helpers through jspawnhelper. REA asks ps which processes are its own, so that it ends no other, and starts the one
// reader it does not trust with a file through prlimit, which sets a limit on memory and time and then becomes that reader, whose own
// program is looked at as every other. The rest are the programs Ghidra starts to read a file.
export const KNOWN = Object.freeze([
  NODE, `${JAVA}/bin/java`, `${JAVA}/lib/jspawnhelper`, "/usr/bin/ps", "/usr/bin/prlimit",
  ...["linux_x86_64", "linux_arm_64"].flatMap((os) => [
    `${GHIDRA}/Ghidra/Features/Decompiler/os/${os}/decompile`,
    `${GHIDRA}/GPL/DemanglerGnu/os/${os}/demangler_gnu_v2_24`,
    `${GHIDRA}/GPL/DemanglerGnu/os/${os}/demangler_gnu_v2_41`,
  ]),
]);

export class Refused extends Error {
  /** @param {keyof typeof EXIT} kind */
  constructor(kind) {
    super(kind);
    this.kind = kind;
  }
}

// --- what a file holds -----------------------------------------------------------------------------------------------
// The rule of tests/program_cases.py, read from headers alone. What it is strict about, and why, stands there.

// A Mach-O program's first four bytes, by byte order and word size: its header's length, its own segment command, where that
// holds its count of sections, and how long the command is without sections and for each one.
const NARROW = { wide: false, header: 28, segment: 0x01, count: 48, fixed: 56, section: 68 };
const WIDE = { wide: true, header: 32, segment: 0x19, count: 64, fixed: 72, section: 80 };
const MACH = new Map([
  ["feedface", { read: "readUInt32BE", ...NARROW }], ["cefaedfe", { read: "readUInt32LE", ...NARROW }],
  ["feedfacf", { read: "readUInt32BE", ...WIDE }], ["cffaedfe", { read: "readUInt32LE", ...WIDE }],
]);
const MH_CORE = 0x04;
const MH_FILESET = 0x0c;
const LC_FILESET_ENTRY = 0x80000035;
const CPU_64 = 0x01000000;
const MAX_COMMANDS = 4096;
const MAX_AREA = 1 << 20;

// A universal table's first four bytes: how long one entry is. A Java class starts as the first does and has its version, 45 or
// more, where the count would be: it is a table only when an entry points at the start of a program.
const TABLES = new Map([["cafebabe", { entry: 20, wide: false }], ["cafebabf", { entry: 32, wide: true }]]);
const REVERSED = new Set(["bebafeca", "bfbafeca"]);
const FIRST_JAVA_VERSION = 45;
const TABLE_LOOKED_THROUGH = 1 << 16;

const four = (data, at) => data.toString("hex", at, at + 4);

/** What one Mach-O program is, "one", "inside" or "broken": the rule's fifth part, its questions asked in the rule's order. */
function walked(data) {
  const form = MACH.get(four(data, 0));
  if (data.length < 24) return "broken";
  const word = (at) => data[form.read](at);
  if (word(12) === MH_CORE || word(12) === MH_FILESET) return "inside";
  if (((word(4) & CPU_64) !== 0) !== form.wide) return "broken";
  const [commands, area] = [word(16), word(20)];
  const end = form.header + area;
  if (commands > MAX_COMMANDS || area > MAX_AREA || end > data.length) return "broken";
  let at = form.header;
  for (let n = 0; n < commands; n += 1) {
    if (at + 8 > end) return "broken";
    const command = word(at);
    const length = word(at + 4);
    if (length < 8 || at + length > end) return "broken";
    if (command === LC_FILESET_ENTRY) return "inside";
    if (command === NARROW.segment || command === WIDE.segment) {
      if (command !== form.segment || length < form.fixed) return "broken";
      if (data.toString("latin1", at + 8, at + 24).replaceAll("\0", "_").startsWith("__PRELINK")) return "inside";
      if (form.fixed + word(at + form.count) * form.section !== length) return "broken";
    }
    at += length;
  }
  return "one";
}

/** What a file that starts as a universal table does is. */
function tabled(data, form) {
  const count = data.readUInt32BE(4);
  const place = (n, field) => {
    const at = 8 + n * form.entry + 8 + field * (form.wide ? 8 : 4);
    return form.wide ? Number(data.readBigUInt64BE(at)) : data.readUInt32BE(at);
  };
  if (!form.wide && count >= FIRST_JAVA_VERSION) {
    const fit = Math.min(count, Math.floor((Math.min(data.length, TABLE_LOOKED_THROUGH) - 8) / form.entry));
    return Array.from({ length: fit }, (_, n) => place(n, 0)).some((at) => MACH.has(four(data, at))) ? "several" : "none";
  }
  if (count !== 1) return count === 0 ? "broken" : "several";
  const head = 8 + form.entry;
  if (data.length < head) return "broken";
  const [at, size] = [place(0, 0), place(0, 1)];
  if (at < head || at + size > data.length) return "broken";
  const program = data.subarray(at, at + size);
  return MACH.has(four(program, 0)) ? walked(program) : "broken";
}

/** The rule's answer for a file: "one", "several", "inside", "broken" or "none". */
function answer(data) {
  const start = four(data, 0);
  if (start === "7f454c46") return ["0400", "0004"].includes(data.toString("hex", 16, 18)) ? "inside" : "one";
  if (start.startsWith("4d5a")) return data.length >= 64 && four(data, data.readUInt32LE(60)) === "50450000" ? "one" : "none";
  if (MACH.has(start)) return walked(data);
  if (data.length < 8) return "none";
  if (REVERSED.has(start)) return data.readUInt32LE(4) === 0 ? "none" : "broken";
  return TABLES.has(start) ? tabled(data, TABLES.get(start)) : "none";
}

const REFUSED = Object.freeze({
  several: "several programs",
  inside: "other programs inside",
  broken: "headers that are not what they say",
  none: "no program",
});

/** Why a file is refused before REA starts, or null for the one answer REA may see: one program. */
export function refusal(data) {
  const said = answer(data);
  return said === "one" ? null : REFUSED[said];
}

// --- who runs beside the driver --------------------------------------------------------------------------------------

const AGAIN_MS = 20;

/** The program a process runs; null for one that has ended, whether or not it still waits to be collected; Refused for one
 * whose program cannot be read. A process that is just ending has dropped its program and may not say yet that it ended, so
 * one with no program is looked at once more. */
function running(proc, pid, again = true) {
  try {
    return readlinkSync(join(proc, pid, "exe"));
  } catch (cause) {
    let state;
    try {
      // "pid (name) state ...", where the name may hold anything, a bracket too.
      state = readFileSync(join(proc, pid, "stat"), "latin1").split(")").at(-1).trim()[0];
    } catch {
      return null;
    }
    if (state === "Z" || state === "X") return null;
    if (cause.code !== "ENOENT" || !again) throw new Refused("a program the image does not know");
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, AGAIN_MS);
    return running(proc, pid, false);
  }
}

/** Throws unless every process of `proc` but the driver runs a program of `known`.
 *
 * Process 1 is let through unread when it is the driver's own parent: it is Knight's wrapper, which makes itself undumpable
 * (sandbox/wrapper/supervise/proc_linux.go Prepare), so Linux shows its program to nobody of its user. Nothing REA or the binary
 * starts can become process 1. */
export function look(proc, known, parent = process.ppid) {
  for (const pid of readdirSync(proc)) {
    if (!/^[0-9]+$/.test(pid) || Number(pid) === process.pid || (Number(pid) === 1 && parent === 1)) continue;
    const program = running(proc, pid);
    if (program !== null && !known.includes(program)) throw new Refused("a program the image does not know");
  }
}

// --- the one conversation --------------------------------------------------------------------------------------------

/** What arrives of one line, copied into one buffer that grows to its cap: a far end that writes a byte at a time costs no
 * more than one that writes it whole. */
export class Held {
  #bytes = Buffer.alloc(0);
  size = 0;

  get room() {
    return this.#bytes.length;
  }

  /** Whether `piece` still fit under `cap`. */
  add(piece, cap) {
    const size = this.size + piece.length;
    if (size > cap) return false;
    if (size > this.#bytes.length) {
      const grown = Buffer.alloc(Math.min(cap, Math.max(size, 2 * this.#bytes.length, 4096)));
      this.#bytes.copy(grown, 0, 0, this.size);
      this.#bytes = grown;
    }
    piece.copy(this.#bytes, this.size);
    this.size = size;
    return true;
  }

  take() {
    const line = this.#bytes.subarray(0, this.size);
    this.#bytes = Buffer.alloc(0);
    this.size = 0;
    return line;
  }
}

const isObject = (value) => typeof value === "object" && value !== null && !Array.isArray(value);

/** REA as a child, asked one thing at a time. Whatever goes wrong, at any moment, ends in `failed`. */
class Conversation {
  #child;
  #held = new Held();
  #errors = 0;
  #next = 1;
  #waiting = null;
  #fail;
  #dropped = 0;
  #over = false;
  /** Whether REA was given up on: what it said before that counts, and nothing it says or does later. */
  late = false;
  /** Whether REA's end no longer ends the run: once a package's files are out, what REA cannot stand in one of them costs that answer and not the files. */
  spare = false;

  constructor(server, options) {
    this.failed = new Promise((_, reject) => { this.#fail = reject; });
    this.failed.catch(() => {});
    // A group of its own, so the end of the run ends whatever it started.
    this.#child = spawn(server[0], server.slice(1), { ...options, detached: true, stdio: ["pipe", "pipe", "pipe"] });
    const over = () => this.#ended();
    this.#child.on("error", over);
    this.#child.on("exit", over);
    this.#child.stdin.on("error", over);
    this.#child.stdout.on("data", (piece) => this.#take(piece));
    this.#child.stdout.on("end", over);
    // Counted and dropped: REA's log may quote the binary.
    this.#child.stderr.on("data", (piece) => {
      this.#errors += piece.length;
      if (this.#errors > MAX_STDERR) this.stop("standard error over its cap");
    });
  }

  stop(kind) {
    if (!this.late) this.#fail(new Refused(kind));
  }

  #ended() {
    if (!this.spare || this.late) {
      this.stop("REA did not run to the end");
      return;
    }
    this.late = true;
    this.end();
    this.#waiting?.resolve({ over: true });
  }

  /** Give up on the question that is open, if it is one of the table's, and on REA with it. */
  giveUp() {
    if (this.late || !this.#waiting?.soft) return;
    const { resolve } = this.#waiting;
    this.late = true;
    this.end();
    resolve({ over: true });
  }

  end() {
    this.#child.stdout.removeAllListeners("data");
    if (this.#child.pid === undefined) return;
    try {
      process.kill(-this.#child.pid, "SIGKILL");
    } catch {
      // Its group has ended already.
    }
  }

  /** End REA once it has said all it was asked, and wait until it is gone, so that nothing it wrote changes any more. */
  async close() {
    const gone = this.#child.exitCode !== null || this.#child.signalCode !== null ? null : new Promise((resolve) => { this.#child.once("exit", resolve); });
    this.late = true;
    this.end();
    await gone;
  }

  tell(method) {
    this.#child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method })}\n`);
  }

  /** Send one request and wait for its answer: the answer's own bytes and its result. `cap` holds the bytes. With `soft`, for a
   * question of the table, an answer over its cap is read to its end and thrown away, and one that is an error is kept as one. */
  ask(method, params, cap, soft = false) {
    const id = this.#next;
    this.#next += 1;
    const answer = new Promise((resolve) => { this.#waiting = { id, cap, resolve, soft }; });
    this.#child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    return Promise.race([answer, this.failed]);
  }

  #take(piece) {
    let rest = piece;
    for (;;) {
      const end = rest.indexOf(0x0a);
      const part = end < 0 ? rest : rest.subarray(0, end);
      if (this.#waiting?.soft && (this.#over || this.#held.size + part.length > this.#waiting.cap)) {
        this.#dropped += part.length + (this.#over ? 0 : this.#held.take().length);
        this.#over = true;
        if (this.#dropped > MAX_DROPPED) {
          this.giveUp();
          return;
        }
        if (end < 0) return;
        const { resolve } = this.#waiting;
        this.#over = false;
        this.#waiting = null;
        resolve({ over: true });
        rest = rest.subarray(end + 1);
        if (rest.length === 0) return;
        continue;
      }
      if (!this.#held.add(part, this.#waiting?.cap ?? 0)) {
        // With nothing asked, any byte is one too many.
        this.stop(this.#waiting === null ? "a message that is not the protocol's" : "answer over its cap");
        return;
      }
      if (end < 0) return;
      if (!this.#read(this.#held.take())) return;
      rest = rest.subarray(end + 1);
      if (rest.length === 0) return;
    }
  }

  #read(line) {
    let message;
    try {
      message = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(line));
    } catch {
      message = null;
    }
    if (!isObject(message) || message.jsonrpc !== "2.0") {
      this.stop("a message that is not the protocol's");
      return false;
    }
    if ("method" in message) {
      this.stop("REA asked or told something");
      return false;
    }
    const waiting = this.#waiting;
    if (waiting === null || message.id !== waiting.id || ("result" in message) === ("error" in message)) {
      this.stop("a message that is not the protocol's");
      return false;
    }
    if ("error" in message && !waiting.soft) {
      this.stop("REA refused the call");
      return false;
    }
    this.#waiting = null;
    waiting.resolve("error" in message ? { line, error: true } : { line, result: message.result });
    return true;
  }
}

/** The structured half of a tool's answer; REA says there what it says in words beside it. */
function structured(result) {
  if (!isObject(result)) throw new Refused("an answer of another shape");
  if (result.isError !== undefined && result.isError !== false) throw new Refused("REA refused the call");
  if (!isObject(result.structuredContent)) throw new Refused("an answer of another shape");
  return result.structuredContent;
}

// REA's words for a format and an architecture, and the parser's. A Mach-O file with a universal header came this far only
// with one program in it. Every other word of REA's is "other", and an architecture it leaves out is "unknown".
const FORMATS = new Map([["elf", "elf"], ["pe", "pe"], ["mach-o", "macho"], ["mach-o-universal", "macho"]]);
const ARCHES = new Set(["x86", "x86_64", "arm64", "arm"]);
const COUNT_LIMIT = 2 ** 31;

function word(value) {
  if (typeof value !== "string" || !/^[a-z0-9][a-z0-9_.-]{0,63}$/.test(value)) throw new Refused("an answer of another shape");
  return value;
}

function count(value) {
  if (!Number.isInteger(value) || value < 0 || value >= COUNT_LIMIT) throw new Refused("an answer of another shape");
  return value;
}

/** What the file is by its own first bytes, for an action that never asks Ghidra. */
function kind(data) {
  const start = four(data, 0);
  if (start === "7f454c46") return "elf";
  if (start.startsWith("4d5a") && answer(data) === "one") return "pe";
  return MACH.has(start) || (TABLES.has(start) && answer(data) !== "none") ? "macho" : "other";
}

/** The driver's line for an action that never asks Ghidra. */
function plain(action, sha256, input, asked, body) {
  return {
    action, format: kind(input), arch: "unknown", backend: "none", procedures: null, strings: null, segments: null, coverage: "unknown",
    ...ending(asked, null, sha256, body),
  };
}

/** The driver's line for the files inside a package. */
function unpacked(sha256, asked, { listed, refused }, inside, body) {
  const { next, ...rest } = ending(asked, null, sha256, body);
  return { action: UNPACK, listed, refused, ...inside, ...rest };
}

/** The end every line has: what was asked and what came of it, the function to go on from, the file, and the answers. */
function ending(asked, next, sha256, body) {
  // A whole number of 64 bits does not fit a number of JavaScript's, so it is written as text.
  return { asked, next: next === null ? null : hex(next), artifact_sha256: sha256, answer_sha256: createHash("sha256").update(body).digest("hex"), answer_bytes: body.length };
}

/** The driver's line, from the bytes that were handed in, REA's two first answers and what came of the action's own questions. */
function summary(action, sha256, opened, overview, { asked, next }, body) {
  const file = opened.result;
  const told = overview.normalized_result;
  // The overview is a piece of work of REA's own over what an engine found, so it names itself first and the engine behind it.
  const engine = overview.analysis_profile?.parameters?.upstream_analysis_profile?.provider;
  if (!isObject(file) || !isObject(told) || !isObject(engine) || !isObject(told.inventory_coverage)) {
    throw new Refused("an answer of another shape");
  }
  // REA names the hash of what it opened. The line holds Knight's own, and another one means REA read another file.
  if (file.sha256 !== sha256) throw new Refused("another file's answer");
  let segments = null;
  if (told.segments !== undefined) {
    if (!Array.isArray(told.segments)) throw new Refused("an answer of another shape");
    segments = count(told.segments.length);
  }
  if (told.segment_count !== undefined) {
    if (segments !== null && told.segment_count !== segments) throw new Refused("an answer of another shape");
    segments = count(told.segment_count);
  }
  const arch = file.architecture ?? null;
  // Ghidra was asked for by name, so another engine's answer is not the one asked for. And Ghidra always gives a list of
  // segments, so none means that it did not load the file.
  if (word(engine.id) !== "ghidra" || segments === null) throw new Refused("an answer of another shape");
  return {
    action,
    format: FORMATS.get(word(file.format)) ?? "other",
    arch: arch === null ? "unknown" : ARCHES.has(word(arch)) ? arch : "other",
    backend: "ghidra",
    procedures: count(told.procedure_count),
    strings: count(told.string_count),
    segments,
    // REA's own word, never one typed in here: a later REA that says more is refused by the parser until it has been read.
    coverage: word(told.inventory_coverage.discovery_coverage),
    ...ending(asked, next, sha256, body),
  };
}

// --- the questions of the table --------------------------------------------------------------------------------------

const ADDRESS = /^0x[0-9a-f]{1,16}$/;
const EVIDENCE = /^ev_[0-9a-f]{64}$/;
// REA's words for a processor that its own question on hardware instructions takes.
const HARDWARE = new Set(["arm", "arm64", "riscv", "xtensa", "mips", "x86", "x86_64"]);

/** The functions REA listed that lie in the program, in the order of their addresses, from `from` on; null when it gave no list. An
 * imported one has a place of its own kind and no code here, so it is not among them. */
function listed(told, from) {
  const rows = told?.normalized_result;
  if (!Array.isArray(rows)) return null;
  const places = rows.map((row) => (isObject(row) ? row.address : null)).filter((place) => typeof place === "string" && ADDRESS.test(place));
  return [...new Set(places.map(BigInt))].filter((place) => place >= from).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

const hex = (place) => `0x${place.toString(16)}`;

/** Ask what the table holds for an action, and give back what came of each question, the answers in the order they came, and the
 * function to begin at again when some were left. `room` is what is left of the cap, `procedures` what the overview counted. */
async function questions(rea, action, { address, path, arch, procedures, room, open, out = null, heard = () => {}, denied = () => {}, cut = () => {} }) {
  const lines = [];
  const ids = new Map();
  let left = room;
  let functions = null;
  let app = null;
  const opened = new Set();
  let before = 0;
  let next = null;
  let stopped = false;
  const able = () => !stopped && open() && !rea.late && left >= LEAST_ROOM;
  const asked = (action === UNPACK ? UNPACKING : QUESTIONS[action]).map(([question, inputs]) => ({ inputs, said: { question, answered: 0, refused: 0, over: 0, unasked: 0 } }));

  const ask = async ({ inputs, said }, place) => {
    const words = (name) => {
      if (name === "$AT") return hex(place);
      if (name === "$ARCH") return HARDWARE.has(arch) ? arch : undefined;
      if (name === "$OUT" || name === "$FIRMWARE") return out[name];
      if (name === "$MADE") return existsSync(out.$OUT) ? out.$OUT : undefined;
      if (/^\$(?:APP|SAVED|MAIN)/.test(name)) {
        app ??= application(out.$OUT);
        // A question that names no file is asked of what REA has open, so it is asked only once REA has opened what it is about.
        const about = { "$APP:complete": app.$APP, $SAVED: app.$APP, "$MAIN:arch": app.$MAIN }[name];
        return about === undefined || opened.has(about) ? app[name] : undefined;
      }
      if (name.startsWith("$FROM:")) return ids.get(name.slice("$FROM:".length));
      const named = `${path}${name.slice("$PATH".length)}`;
      if (!existsSync(named)) linkSync(path, named);
      return named;
    };
    for (const input of inputs) {
      const given = able() ? filled(input, words) : undefined;
      if (given === undefined) {
        said.unasked += 1;
        continue;
      }
      const came = await rea.ask("tools/call", { name: said.question, arguments: given }, left - 1, true);
      if (came.over) {
        said.over += 1;
        if (!rea.late) cut(said.question);
        continue;
      }
      lines.push(came.line);
      left -= came.line.length + 1;
      if (!came.error && !isObject(came.result)) throw new Refused("an answer of another shape");
      if (came.error || came.result.isError === true) {
        said.refused += 1;
        denied(said.question, came.result);
        continue;
      }
      const told = structured(came.result);
      said.answered += 1;
      if (said.question.startsWith("open_")) opened.add(given.path);
      heard(said.question, told);
      if (typeof told.evidence_id === "string" && EVIDENCE.test(told.evidence_id)) ids.set(said.question, told.evidence_id);
      if (action === "functions" && said.question === "list_procedures") {
        const every = listed(told, 0n);
        functions = every?.filter((one) => one >= address) ?? null;
        before = (every?.length ?? 0) - (functions?.length ?? 0);
      }
    }
  };

  // In `functions` a question that names $AT is asked of each function, and every one of them before the next function's turn, so
  // that what was not reached is a run of whole functions behind one address.
  const each = action === "functions" ? asked.filter(({ inputs }) => JSON.stringify(inputs).includes("$AT")) : [];
  for (const one of asked) {
    if (!each.includes(one)) await ask(one, address);
    // The last question that writes: what follows only reads what is out.
    if (action === UNPACK && one.said.question === "extract_uefi_firmware") rea.spare = true;
  }
  for (const { inputs, said } of each) said.unasked = functions === null ? procedures : before * inputs.length;
  const lost = () => each.reduce((sum, { said }) => sum + said.over, 0);
  for (const [n, place] of (functions ?? []).entries()) {
    const [began, over] = [able(), lost()];
    let whole = began;
    for (const one of each) {
      whole &&= able();
      await ask(one, place);
    }
    if (next !== null) continue;
    // One that was cut, or whose answer did not fit in what was left, is begun again in another call, which has the whole cap for it, and
    // this one ends there. But for the first of a call: one too large for any call would else be begun again for ever.
    if (!began || (n > 0 && (!whole || lost() > over))) {
      next = place;
      stopped = true;
    } else if (!able()) next = functions[n + 1] ?? null;
  }
  return { asked: asked.map(({ said }) => said), lines, next };
}

// --- the files inside a package ---------------------------------------------------------------------------------------

// REA's words for an entry of a package. A link, a folder and a note are no file, and REA leaves them out without a word.
const ENTRIES = ["file", "directory", "symlink", "slice", "metadata"];

// REA's own words for why it takes nothing out of a package: a path in it that leads out of its folder, or more than REA's limits
// allow. Any other word of REA's, or none, is "other". Its message quotes the package, so the message goes no further.
const REASONS = new Set(["path", "limit"]);

/** Why REA refused, as one of three words. */
function reason(result) {
  let said = null;
  try {
    said = JSON.parse(result.content[0].text).error.details.reason;
  } catch { /* an answer that names no reason */ }
  return REASONS.has(said) ? said : "other";
}

/** How many entries of each kind REA listed in the package, the package itself aside, or null when it gave no such list. */
function entries(told) {
  const steps = told?.normalized_result?.substeps;
  const listed = Array.isArray(steps) ? steps[0]?.evidence?.normalized_result?.occurrences : null;
  if (!Array.isArray(listed)) return null;
  const kinds = listed.filter((one) => isObject(one) && one.parent_occurrence_id !== null).map((one) => one.entry_kind);
  if (kinds.some((kind) => !ENTRIES.includes(kind))) throw new Refused("an answer of another shape");
  return Object.fromEntries(ENTRIES.map((kind) => [kind, count(kinds.filter((one) => one === kind).length)]));
}

/** Every regular file under `folder`, by its path in the order of its bytes. A link is not followed and counts as none. */
function files(folder) {
  if (!lstatSync(folder, { throwIfNoEntry: false })?.isDirectory()) return [];
  const names = readdirSync(folder, { withFileTypes: true, encoding: "buffer" }).sort((a, b) => Buffer.compare(a.name, b.name));
  return names.flatMap((one) => {
    const place = Buffer.concat([Buffer.from(folder), Buffer.from("/"), one.name]);
    if (one.isDirectory()) return files(place);
    return one.isFile() ? [place] : [];
  });
}

/** The bytes of a regular file REA wrote. No link is followed, nothing else is waited on, and one larger than REA's own limit for a whole package is none of REA's. Of one
 * larger than `most` its first bytes alone. */
function written(place, most = Infinity) {
  let held;
  try {
    held = openSync(place, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch {
    throw new Refused("an answer of another shape");
  }
  try {
    const about = fstatSync(held);
    if (!about.isFile() || about.size > MAX_WRITTEN) throw new Refused("an answer of another shape");
    // One byte more than it says of itself, so that a file that grows under the reading is met and never read to its end.
    if (about.size > most) {
      const start = Buffer.alloc(most);
      return start.subarray(0, readSync(held, start, 0, most, 0));
    }
    const data = Buffer.alloc(about.size + 1);
    let size = 0;
    for (let more = 1; more > 0 && size < data.length; size += more) more = readSync(held, data, size, data.length - size, null);
    if (size !== about.size) throw new Refused("an answer of another shape");
    return data.subarray(0, size);
  } finally {
    closeSync(held);
  }
}

// An application is looked for among this many files and no further. A name that is not plain text is none REA is told: it would not reach it unchanged.
const MAX_LOOKED = 20000;
const PLAIN = /^[ -~]+$/;
const HEAD = 4096; // what of a program is read to know its processor
const SAVED = [Buffer.from("bplist00"), Buffer.from("NSKeyedArchiver")];
const ARCHITECTURES = new Map([[0x0100000c, "arm64"], [0x01000007, "x86_64"]]);

/** The architecture REA is asked about in a Mac or phone program, arm64 or x86_64, and in a universal one arm64 before the other. Undefined for any other file, a 32 bit
 * program among them. */
function architecture(data) {
  const start = four(data, 0);
  if (data.length < 8) return undefined;
  if (MACH.has(start)) return ARCHITECTURES.get(data[MACH.get(start).read](4));
  // A Java class begins as a universal table does (TABLES).
  if (!TABLES.has(start) || data.readUInt32BE(4) >= FIRST_JAVA_VERSION) return undefined;
  const { entry } = TABLES.get(start);
  const types = Array.from({ length: Math.min(data.readUInt32BE(4), Math.floor((data.length - 8) / entry), 16) }, (_, n) => ARCHITECTURES.get(data.readUInt32BE(8 + n * entry)));
  return [...ARCHITECTURES.values()].find((one) => types.includes(one));
}

/** The first application among the files REA took out, by the words of UNPACKING: its folder, a saved object in it by its place in that folder, its program, and
 * that program's architecture. The names are the package's own. They go to REA alone, which made these very files, and into no line of the driver's. */
function application(root) {
  try {
    return among(root);
  } catch {
    // REA still runs here, so a file can go while it is looked at. Then no application is asked about, and the files stand.
    return {};
  }
}

function among(root) {
  const found = files(root).slice(0, MAX_LOOKED).map(String).filter((place) => PLAIN.test(place));
  // An application holds others inside it, its helpers, so the one that lies least deep is taken, and of two the first by name.
  const depth = (place) => place.split("/").length - (place.endsWith("/Contents/Info.plist") ? 1 : 0);
  const info = found.filter((place) => /\.app\/(?:Contents\/)?Info\.plist$/.test(place.slice(root.length))).sort((a, b) => depth(a) - depth(b))[0];
  if (info === undefined) return {};
  const folder = info.replace(/\/(?:Contents\/)?Info\.plist$/, "");
  const inside = found.filter((place) => place.startsWith(`${folder}/`));
  const saved = inside.find((place) => {
    if (/\.(?:nib|storyboardc)(?:\/|$)/.test(place) || lstatSync(place).size > MAX_ANSWER) return false;
    const data = written(place);
    return data.subarray(0, SAVED[0].length).equals(SAVED[0]) && data.includes(SAVED[1]);
  });
  // The program lies in Contents/MacOS of a Mac's application and beside Info.plist in a phone's.
  const beside = info.endsWith("/Contents/Info.plist") ? `${folder}/Contents/MacOS/` : `${folder}/`;
  const programs = inside.filter((place) => place.startsWith(beside) && !place.slice(beside.length).includes("/") && architecture(written(place, HEAD)) !== undefined);
  const main = programs.find((place) => place.slice(beside.length) === folder.slice(folder.lastIndexOf("/") + 1, -".app".length)) ?? programs[0];
  return { $APP: folder, "$APP:complete": "complete", $SAVED: saved?.slice(folder.length + 1), $MAIN: main, "$MAIN:arch": main && architecture(written(main, HEAD)) };
}

/** The pieces one call hands back, of the files REA took out of the package `sha256`: from the one at `begin` on, the programs first, none twice and none that
 * is empty or the package itself. No name of a file leaves here: a piece is its bytes, its size and its hash. */
function pieces(folders, sha256, begin) {
  const found = folders.flatMap(files);
  const seen = new Set([sha256]);
  const kept = [];
  let [same, empty] = [0, 0];
  for (const place of found) {
    const data = written(place);
    const size = data.length;
    if (size === 0) {
      empty += 1;
      continue;
    }
    const hash = createHash("sha256").update(data).digest("hex");
    if (seen.has(hash)) {
      same += 1;
      continue;
    }
    seen.add(hash);
    kept.push({ place, size, sha256: hash, program: kind(data) !== "other" });
  }
  const order = [...kept.filter((one) => one.program), ...kept.filter((one) => !one.program)];
  const taken = [];
  let [large, room, next] = [0, MAX_PIECE_BYTES, null];
  for (let at = begin; at < order.length; at += 1) {
    const one = order[at];
    if (taken.length === MAX_PIECES || (one.size > room && (taken.length > 0 || large > 0))) {
      next = at;
      break;
    }
    // Too large for any call, and the first of this one: passed over and counted, or no call would ever get behind it.
    if (one.size > room) large += 1;
    else {
      taken.push(one);
      room -= one.size;
    }
  }
  // Read a second time, so that not all of a package is held at once, and held to the first: a file that changed in between ends the run.
  const bodies = taken.map(({ place, sha256: hash }) => {
    const data = written(place);
    if (createHash("sha256").update(data).digest("hex") !== hash) throw new Refused("an answer of another shape");
    return data;
  });
  return { line: { files: found.length, same, empty, begin, large, next, pieces: taken.map(({ sha256: hash, size }) => ({ sha256: hash, size })) }, bodies };
}

/** What REA is started with: the settings of the image it needs, by name, and a home and a temporary folder of the run's. */
function settings(environment, home, temporary) {
  const kept = ["PATH", "JAVA_HOME", "GHIDRA_INSTALL_DIR", "GHIDRA_HEADLESS_MAXMEM", "LANG"];
  return Object.fromEntries([
    ...kept.filter((name) => environment[name] !== undefined).map((name) => [name, environment[name]]),
    ["HOME", home], ["TMPDIR", temporary],
  ]);
}

/** Everything but the printing: the bytes of standard output, or Refused. The options are the tests'. */
export async function drive(action, address, input, options = {}) {
  const { server = SERVER, known = KNOWN, proc = "/proc", parent = process.ppid, root = "/tmp", deadline = DEADLINE_MS } = options;
  const { asking = Math.min(ASKING_MS, deadline), late = Math.min(LATE_MS, deadline) } = options;
  if (!ACTIONS.includes(action)) throw new Refused("usage");
  if (input.length === 0) throw new Refused("no input");
  if (input.length > MAX_INPUT) throw new Refused("input over its cap");
  const why = OF_ONE_PROGRAM.includes(action) ? refusal(input) : null;
  if (why !== null) throw new Refused(why);
  const sha256 = createHash("sha256").update(input).digest("hex");
  const own = mkdtempSync(join(root, "knight-rea-"));
  const [home, temporary, path] = ["home", "tmp", "artifact"].map((name) => join(own, name));
  let rea = null;
  let ended = null;
  let giving = null;
  let looking = null;
  const began = performance.now();
  try {
    mkdirSync(home, { mode: 0o700 });
    mkdirSync(temporary, { mode: 0o700 });
    writeFileSync(path, input, { flag: "wx", mode: 0o400 });
    rea = new Conversation(server, { cwd: own, env: settings(process.env, home, temporary) });
    ended = setTimeout(() => rea.stop("deadline"), deadline);
    giving = setTimeout(() => rea.giveUp(), late);
    const seen = () => {
      try {
        look(proc, known, parent);
      } catch (cause) {
        rea.stop(cause instanceof Refused ? cause.kind : "a fault of the driver's own");
      }
    };
    looking = setInterval(seen, LOOK_EVERY_MS);
    // No capability is declared, and no request carries a progress token.
    const greeting = await rea.ask("initialize", {
      protocolVersion: PROTOCOL, capabilities: {}, clientInfo: { name: "knight-rea-driver", version: "1" },
    }, MAX_GREETING);
    if (!isObject(greeting.result) || greeting.result.protocolVersion !== PROTOCOL) throw new Refused("an answer of another shape");
    rea.tell("notifications/initialized");
    const call = (name, given, cap) => rea.ask("tools/call", { name, arguments: given }, cap);
    const first = [];
    let [file, told] = [null, null];
    if (WITH_GHIDRA.includes(action)) {
      const opened = await call("open_binary", { path, provider_id: "ghidra" }, MAX_ANSWER - 2);
      file = structured(opened.result);
      const overview = await call("binary_overview", {}, MAX_ANSWER - 2 - opened.line.length);
      told = structured(overview.result);
      first.push(opened.line, overview.line);
    }
    const room = MAX_ANSWER - first.reduce((size, one) => size + one.length + 1, 0);
    const package_ = { listed: null, refused: null };
    const out = { $OUT: join(own, "out"), $FIRMWARE: join(own, "firmware") };
    // The questions whose answer was too large to keep, and which REA had finished all the same.
    const finished = new Set();
    const { asked, lines, next } = await questions(rea, action, {
      out,
      heard: (question, answer) => { if (action === UNPACK && question === "inspect_artifact") package_.listed = entries(answer); },
      denied: (question, answer) => { if (question === "extract_artifact") package_.refused = reason(answer); },
      cut: (question) => finished.add(question),
      address, path, room, arch: file?.result?.architecture, procedures: told === null ? 0 : count(told.normalized_result?.procedure_count),
      open: () => performance.now() - began < asking,
    });
    look(proc, known, parent);
    const feed = Buffer.from("\n");
    const body = Buffer.concat([...first, ...lines].flatMap((one) => [one, feed]));
    if (body.length === 0) throw new Refused("no answer at all");
    let inside = null;
    if (action === UNPACK) {
      // What came up to here still ends the run. Then REA goes, so the files it wrote no longer change under the reading.
      await Promise.race([new Promise((resolve) => { setImmediate(resolve); }), rea.failed]);
      // A question that was still open when REA was given up on may have left half a file, so nothing of its folder is handed over.
      await rea.close();
      const done = (name) => finished.has(name) || asked.some((one) => one.question === name && one.answered > 0);
      inside = pieces([...(done("extract_artifact") ? [out.$OUT] : []), ...(done("extract_uefi_firmware") ? [out.$FIRMWARE] : [])], sha256, Number(address));
    }
    const line = Buffer.from(JSON.stringify(inside !== null ? unpacked(sha256, asked, package_, inside.line, body) : told === null ? plain(action, sha256, input, asked, body)
      : summary(action, sha256, file, told, { asked, next }, body)), "ascii");
    if (line.length > MAX_LINE) throw new Refused("an answer of another shape");
    // A message, an end or a stranger that came while the line was made still ends the run.
    await Promise.race([new Promise((resolve) => { setImmediate(resolve); }), rea.failed]);
    return Buffer.concat([line, feed, body, ...(inside?.bodies ?? [])]);
  } finally {
    clearTimeout(ended);
    clearTimeout(giving);
    clearInterval(looking);
    rea?.end();
    try {
      rmSync(own, { recursive: true, force: true });
    } catch {
      // Something REA started may still write there. The folder is in the container's own /tmp and ends with it, so what is
      // left takes nothing from an answer that is whole.
    }
  }
}

/** Standard input whole, or Refused past the cap or the deadline. */
async function handed(stream, deadline) {
  const pieces = [];
  let size = 0;
  const ending = setTimeout(() => stream.destroy(new Refused("deadline")), deadline);
  try {
    for await (const piece of stream) {
      size += piece.length;
      if (size > MAX_INPUT) throw new Refused("input over its cap");
      pieces.push(piece);
    }
  } finally {
    clearTimeout(ending);
  }
  return Buffer.concat(pieces);
}

export async function main(argv, options = {}) {
  // One clock for the whole run, the reading of the file in it.
  const { deadline = DEADLINE_MS } = options;
  const began = performance.now();
  try {
    const [action, said, ...more] = argv;
    if (more.length !== 0 || !ACTIONS.includes(action) || !/^(0|[1-9][0-9]{0,19})$/.test(said ?? "")) throw new Refused("usage");
    const address = BigInt(said);
    if (address >= 2n ** 64n || (address !== 0n && !TAKES_ADDRESS.includes(action)) || (address === 0n && action === "one_address")) throw new Refused("usage");
    const input = await handed(process.stdin, deadline);
    const output = await drive(action, address, input, { ...options, deadline: Math.max(1, deadline - (performance.now() - began)) });
    await new Promise((resolve, reject) => { process.stdout.write(output, (error) => (error ? reject(error) : resolve())); });
    return 0;
  } catch (cause) {
    const kind = cause instanceof Refused ? cause.kind : "a fault of the driver's own";
    process.stderr.write(`rea driver: ${kind}\n`);
    return EXIT[kind];
  }
}

if (process.argv[1] !== undefined && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exit(await main(process.argv.slice(2)));
}
