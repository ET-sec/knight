# rea: Knight's driver of REA

REA (npm `rea-agents`) is a Model Context Protocol (MCP) server that drives
Ghidra. This folder holds Knight's own client of it, `driver/driver.mjs`, the
image's Dockerfile and the lock of every package REA needs. The profile
`rea.static` (`profiles/re/rea.static.yaml`) names the driver with seven
actions and `rea.unpack` (`profiles/re/rea.unpack.yaml`) with an eighth. Images
of this folder have been built for x86-64, before `ws` was raised (below). The
seven ran in one over small files under Docker's own runtime, and the eighth over
small packages, under that one and under gVisor. Neither has run on knight-re yet.

**What one run does.** The file arrives on standard input, and the call names an
action. The driver writes the file to a place of its own, starts REA and asks the
questions `driver/questions.mjs` holds for that action. It prints one line of its
own, then REA's answers as they came, one on each line. `parse.rea_evidence_v1`
reads the line and hashes the answers.

| Action | What is asked |
|---|---|
| `binary_overview` | how many functions, strings and parts Ghidra found |
| `whole_program` | every list Ghidra has: parts, functions, names, strings, Mac class names |
| `functions` | each function in turn: its code, its calls, what it touches, its hardware instructions. An address names the one to begin at |
| `one_address` | everything there is to ask about one address |
| `look_for` | Knight's own lists: words such as `password`, the functions of `config/kb/`, tables a cipher needs |
| `program_file` | what the file says of itself, without Ghidra: protections, libraries, certificates, resources, the packages a Go, Rust or .NET program was built from |
| `other_file` | a file that is no program: a package, a firmware image, a database, a saved record |

The first five open the file with Ghidra first and ask for its overview.

**The files inside a package.** The eighth action, `unpack`, has REA take the files
out of an archive or a firmware image into a folder of the call's own. The driver
waits until REA is gone, then prints its line, REA's answers, and behind them the
files, one behind the other: programs first, none twice, none that is empty, 64 of
them and 40 MiB at most. The line names each by its SHA-256 and size and holds no
name out of the package. The number the call names is the place of the file to begin
at, and the line says where the next call goes on. REA refuses the whole of a
package that holds one path leading out of its folder, or that is larger than 256
MiB unpacked: the line gives the reason as one word. REA leaves out a link and says
nothing of it, so the line counts what REA listed beside what came out. A package
inside a package comes out as a file and is not opened. When a Mac or iPhone
application is among the files, REA opens it and is asked for its windows and
buttons and for the first saved object in it. Then REA opens the program that bears
the application's name, or else the first one, and is asked which libraries it would
load. What wants a Mac's own programs, such as its signature, is not asked. `parse.rea_pieces_v1` reads
the line and holds each file to its hash.

**Nothing is left out without a word.** The line counts for each question of the
action how often REA answered, how often it refused, how often an answer was too
large or too late, and how often the question was not asked. REA refuses a question
for another kind of file, so most questions of `other_file` end so. After 700
seconds no question is begun, and what came before is kept. When `functions` could
not reach them all, the line names the one to begin at in another call, and a call
that begins there counts the ones before it as not asked.

**Three things a reader has to know.** Where REA gives a long list in pages, the
driver asks for the largest page and reads no second one: only REA's own answer says
that there is more. A function whose answer is too large for a whole call is passed
over by the call that begins with it, and is then in no answer; that call's line counts
it as too large. And when the lists of a large program together pass 16 MiB,
`whole_program` keeps the first ones: the list of names comes near the end, and no other
action brings it.

**What it does not do.** REA 7.2.0 offers 288 tools, and `questions.yaml` names each
one: 118 are asked, and 170 are not, each group with its reason. The driver calls no
other, whatever REA offers. It declares nothing to REA and answers nothing REA asks.
It keeps no word of REA's log. For every action but `other_file` and `unpack`, a file that holds
more than one program is refused before REA starts, since REA would describe one of
them and say nothing of the others. The rule stands in `tests/program_cases.py`, with
one table of files that this driver, re-identify and Ghidra's entry are all held to.

**What that costs.** A file that is no Linux, Windows or Mac program is looked at by
`other_file` and `unpack` alone, so Ghidra never sees a raw firmware image: it has loaders that
read many other kinds, and some hold many programs. A program laid as plain bytes
inside another one is seen by no rule here.

**The answers are a stranger's words.** A string, a name or a piece of code can be
written to read like an order or like a finding. So they are sealed as evidence, and
the record and the report hold counts and hashes of them alone.

**The line is the binary's word.** REA, Ghidra and the driver share one user in
one container with the binary. One that took REA over could print a line of its
own. So the parser takes closed words, whole numbers and hashes from the line,
and nothing more is decided on it.

**When a run fails** nothing is printed, and the exit code says why:

| Code | Why |
|---|---|
| 2 | a fault of the driver's own |
| 3 | no action of the table, or an address the action does not take |
| 4 | no binary arrived |
| 5 | the run passed its deadline |
| 6 | the file holds several programs |
| 7 | the file holds other programs inside it, as a kernel collection or a core dump does |
| 8 | the file's table or its load commands are not what they say |
| 9 | the file is no program of a kind this driver hands on |
| 10 | one of the first two answers is over the cap, 16 MiB |
| 11 | the binary is over 64 MiB |
| 12 | REA could not be started, or ended early |
| 13 | REA wrote something that is not the protocol's |
| 14 | REA asked the driver for something, or told it something unasked |
| 15 | REA refused to open the file or to give its overview |
| 16 | an answer is not of the shape REA 7.2.0 gives |
| 17 | REA names another file than the one it was handed |
| 18 | a program runs beside the driver that the image does not know |
| 19 | REA's log is over 8 MiB |
| 20 | no question was answered or refused, so there is nothing to keep |

3 to 10 mean what they mean in `containers/re-identify/`.

## What it holds

| Part | Version | Upstream | License |
|------|---------|----------|---------|
| REA, the npm package `rea-agents` | 7.2.0, released 2026-12-17 | https://github.com/morluto/rea | MIT |
| 133 packages REA needs | `package-lock.json` names each | the npm registry | each its own, as `package-lock.json` gives it; `openpgp` is under the GNU Lesser General Public License (LGPL), version 3 or later, and one, the `commander` of `lzma-purejs`, names none |
| Ghidra, the release zip | 12.2 | https://github.com/NationalSecurityAgency/ghidra | Apache-2.0; the `GPL/` folder of the zip holds separate programs under the GNU General Public License (GPL), shipped as upstream ships them |
| Gradle, in the build alone | 9.9.4 | https://gradle.org | Apache-2.0 |
| guava, in the place of the one in Ghidra's zip | 33.7.2 | https://github.com/google/guava | Apache-2.0 |
| Node, the one program `node` | 24.24.0, from the `node` image | https://nodejs.org | MIT |
| `driver/`: the driver and its table of questions | Knight's own | this repository | Apache-2.0 |
| In-image wrapper | Knight's own | [sandbox/wrapper/](../../sandbox/wrapper/README.md), built from source in the `wrapper` stage | Apache-2.0 |

Copyleft source: upstream's own, unmodified.

Ghidra, Gradle and guava come and are built as in `containers/ghidra/`, word for word but
for the folder the wrapper is built in, and the same parts with a published hole are left out, and `gradle-signing-key.asc` is the same
file. The [README there](../ghidra/README.md) gives the reasons, and
`tests/test_rea_folder.py` holds the two Dockerfiles to each other.

## How it is held

npm attests REA's release with Sigstore, and Knight has no verifier for that. So
REA's row in `config/supply/trust.yaml` is of kind `npm_lock` and pins no identity.
Instead:

- `package-lock.json` pins each package by its address on the npm registry and its
  SHA-512, and `package-dates.json` gives the day each came out. The newest is held
  to the cooldown of 7 days: it is `ws` 8.23.4, of 2026-12-18, which cleared it on
  2026-12-25. REA itself is of 2026-12-17.
- One package is another version than REA asks for. REA 7.2.0 wants `ws` at
  exactly 8.23.2, and on 2026-12-31 a flaw in it was made public
  (GHSA-25qv-j4h4-x525): a peer on a websocket can keep it busy. The container has
  no network, so nobody reaches it there. 8.23.4 is the first version without the
  flaw, and `overrides` in `package.json` puts it in. `supply.NPM_OVERRULED` holds
  that one line, for REA 7.2.0 alone, and any other is refused.
- `tool.lock` pins REA's own package by the same SHA-512, and Ghidra's zip, Gradle's
  zip, Gradle's signature and guava by the SHA-256 and size `containers/ghidra/tool.lock`
  gives them.
- One step of the build has a network: `npm ci` in one exact form, which installs
  what the lock names and runs no package's script. `supply` holds the step letter
  for letter and refuses any other.

It installs by the maintainer's order of 2026-12-27 to turn on every tool:
`supply.ORDERED` holds `rea` by its fingerprint, every hash `tool.lock` names and
all that `package-lock.json` says: each package with its version, address, SHA-512
and marks. A lock that says anything else is refused until a person writes the new line
there. The line was written anew on 2026-12-31 for `ws` 8.23.4, under the
maintainer's general permission; the maintainer has not looked at that fingerprint. On a Mac the install
takes it with the other tools; on any other machine only `--also rea` does.

## REA's own copies of its packages

REA's archive carries copies of the packages it needs. Node would take those
before the ones `package-lock.json` names, so the image removes them in a step
with no network. Another package could bring copies in the same way, and npm says
nothing of them, so the same step holds every package that stands anywhere in the
tree to a place of the lock, and the build stops and names the first that has
none. One archive, pino's, holds tests with made-up packages; the step takes that
folder away first. What runs is what the lock names, each package by its own hash. If a REA does not start that way, `rea` goes
back to proposed. The copies are not put back.

## How the lock was made

It was made on 2026-12-27 from two public things, read as data: REA's own list of
its packages, the `package-lock.json` of its repository, at commit
`b945c9c83362fc49e12082378d09f77b2a386544`, and npm's description of each package.
npm's signed statement for 7.2.0 names that commit, REA's repository and the
SHA-512 npm gives for the package. The signature on the statement was not checked,
since Knight has no Sigstore verifier. Nothing was installed, unpacked or started.

The lock has 195 places. The build installs 134 of them and leaves out 61 that are
optional. By the marks in the lock no package but REA brings copies of others, and
the build holds that. One mark was taken out:
`workspaces`, on `@xterm/headless`. Two versions are others than in REA's list:
`ws`, as said above, and `minimatch` 10.2.6 and not 11.0.10. frida asks for version 10, REA's list sets that
aside by a word this shorter lock does not carry, and `npm ci` refuses a lock that
disagrees with itself. Both are optional, so neither is installed. The one package with an install script is
frida. It is optional, so it is left out.

For another version, by hand, since npm's own file does not do: it marks the
copies as part of REA (`inBundle`), with no hash of their own, and `supply` refuses
each such entry.

1. Take the packages from REA's own list at the commit npm's statement for that
   version names, so that REA runs on the versions its maker lists, and hold each
   address and SHA-512 to what the registry gives. REA itself is not in the list:
   its entry is written from what the registry says of it. Leave out what only
   REA's makers need (`dev`), and mark as `optional` each package that is asked for
   as an optional one alone, since the npm step skips a package by that mark.
2. Take out every `hasShrinkwrap`, `bundleDependencies` and `inBundle` and every
   other key `supply.NPM_ENTRY_KEYS` does not list, and write down here each mark
   and the package it stood on.
3. No place in the lock lies under `node_modules/rea-agents/node_modules/`, since
   the image removes that folder.
4. Read the day each package came out from the registry into `package-dates.json`.
5. See whether that REA still asks for a `ws` with the flaw. If not, take the line
   out of `supply.NPM_OVERRULED` and `overrides` out of `package.json`; else write
   the line anew for it.
6. Write the version, the day and REA's SHA-512 into `tool.lock`. A change in
   either lock wants its new line in `supply.ORDERED`.

Nothing here follows REA's releases by itself. The daily freshness check names new
releases of Ghidra and LIEF alone, so a person looks for REA's.

## Seen and not seen

Seen in an image built for x86-64, over small files: `npm ci` takes the lock, REA
starts without its two optional parts, `@napi-rs/lzma` and `@lydell/node-pty`, and
all seven actions end with a line `parse.rea_evidence_v1` reads.

- **Not seen: arm64.** REA has to start there without the two parts too. If it does
  not, they are named in the lock and the npm step's words change with them. frida
  stays out then by a way of its own.
- **Not held: the versions in the image.** The build stops when a package folder is
  in no place of the lock. No test reads each folder's version yet.
- **Not measured: what a call needs.** The profile says `NOT MEASURED` until its
  memory, its `/tmp` and its processes are measured on knight-re with this image.

## Its tests

`tests/test_rea_folder.py` reads this folder and builds nothing. The driver's own
tests (`tests/test_rea_driver.py`) start it under a Node with a stand-in
for REA, the first Node on the path. Where there is none each test is skipped by
name, and under continuous integration (CI) it fails instead.
