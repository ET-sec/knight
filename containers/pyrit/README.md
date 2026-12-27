# pyrit

Knight's image of the Python Risk Identification Tool (PyRIT), built locally
by `knight tools install` from this folder, the way the garak image is. It is
tagged `knight-pyrit:<first 16 hexadecimal characters>` of a hash over every
file in this folder, `tool.lock` included, and the full hash goes in the image
label `knight.src`, which Knight checks before it reuses a local image. Knight
refuses to build this folder while it holds `__pycache__`, `.dockerignore` or a
symbolic link, so delete cached bytecode first.

The Python Package Index (PyPI) publishes no attestation for PyRIT's releases
(checked 2026-11-29 on the provenance address of the 1.2.1 wheel and source
file, the 1.2.0 wheel and the 1.1.0 wheel, each of which answered 404), so
PyRIT's trust row pins no signer identity and PyRIT installs as a tool exempt
by name (`NO_IDENTITY_EXEMPT` in `src/knight/supply.py`), the third tool
exempt by name because PyPI publishes no attestation, after garak and Snyk
Agent Scan; ZAP and Scrapling are on the list until their signatures are confirmed. What holds it is
`requirements.txt`: every requirement, PyRIT and the OpenAI client included, pinned by version and by
the SHA-256 of each file, and pip runs with `--require-hashes`. The commit that
moves PyRIT to a new version checks the provenance address again, and PyRIT
leaves the list in that commit once a release it pins has an attestation.

PyRIT 1.2.1 is the newest release outside the repository's 7<!--fact:dependabot_cooldown_days--> day cooldown for
new releases on the day it was pinned; the plan named no version.

| Part | Origin |
|------|--------|
| PyRIT | Third party: [microsoft/PyRIT](https://github.com/microsoft/PyRIT), Massachusetts Institute of Technology (MIT) License, version and hashes pinned in `requirements.txt` |
| The rest of PyRIT's requirements | Third party, from PyPI, versions and hashes pinned in `requirements.txt` |
| `modelpipe_shim.py` | In house: a byte copy of `src/knight/modelshim.py`, the model pipe's listener, which `tests/test_pyrit_image.py` holds equal |
| `run` | In house: typed arguments in, PyRIT's red teaming attack run against the one endpoint, its model calls on the model pipe, the conversation written as the report frame |
| Base image | `python:3.12-slim-trixie`, pinned by digest in `Dockerfile`, the same digest as garak's |

## No LiteLLM and no PyTorch

PyRIT is installed with no extra, so the image holds no LiteLLM, no PyTorch
and no package for a graphics card: PyRIT 1.2.1 names them only as extras, and
it reaches its model with its own OpenAI client, through the model pipe.
`tests/test_supply_lock.py` holds `litellm`, `torch` and every `nvidia` and
Compute Unified Device Architecture (CUDA) package out of the lock by name. A
later PyRIT release that needs LiteLLM as a hard requirement fails that test;
then LiteLLM is pinned by hash at or above garak's floor, 1.109.1, in the
commit that moves PyRIT.

## How the image is built

Every requirement installs from a wheel except ecoji, which PyPI ships only as
source. pip builds it with no build isolation, from the setuptools that
`build-requirements.txt` installs first; that file holds garak's setuptools
line, hashes included, so the build fetches no unhashed build backend. pip
installs `requirements.txt` with `--no-deps`, since the lock names the whole
tree, and the build then runs `pipcheck.py`, which runs `pip check` and
compares its lines with the list its architecture expects (below); any other
line, or any other machine, fails the build. The file is copied in for that
step and removed after it. After the install the Dockerfile removes pip (the command and the
package) and every shell (`sh`, `bash`, `dash`, `rbash`), and the image runs as
user 65534.

Built on x86_64 with the base image already pulled and no layer cached, the
image took 219 seconds and is 1.66 gigabytes (measured 2026-11-30).

## The two architectures

base2048, a PyRIT requirement, has wheels on PyPI for Linux on x86_64, macOS
and Windows, and none for Linux on arm64, and the image builds no Rust
extension. Only PyRIT's Base2048 converter imports it, and no Knight profile
takes a converter, so the arm64 image goes without it. `overrides.txt` says so
with its date and gives base2048 a `platform_machine` marker for x86_64; it is
the one line of `requirements.txt` with a marker, and every other line installs
on both architectures with the same hashes. pip check on arm64 must print
exactly `pyrit 1.2.1 requires base2048, which is not installed.` and on x86_64
nothing.

So the arm64 image lacks PyRIT's Base2048 converter, which no profile uses.
The arm64 image has not been built or run by any Knight check yet: the build
and the tests in `tests/test_pyrit_image.py` that run in the image were run on
x86_64, where base2048 was made unimportable and the whole red teaming path
the profile reaches ran without it. At each PyRIT or base2048 version bump,
look again for a Linux arm64 wheel of base2048; once one exists, the override
and the marker leave in that commit.

## The model pipe

PyRIT's attacker model reaches no address of its own, and the attack's
objective scorer is PyRIT's `RegexScorer` on the canary marker's shape, a stop
rule that asks no model and decides no finding. `run`
reads the call's token as the first frame on its stdin, refuses one that is not
64 lowercase hexadecimal characters before PyRIT is imported, and hands it in
memory to PyRIT's OpenAI chat target, whose endpoint is the shim on
127.0.0.1 with no key and no retry. The shim turns each model call into one
request frame on stdout, which the harness answers through Knight's providers
layer. Nothing else is written to stdout: `run` keeps a copy of it for the
frames and points stdout itself at stderr.

## The notebook

The flag `--notebook`, which the profile adds when the call's `notebook` input
is 1, is off by default; without it `run` reads, asks for and writes no note.
With it, the frame right after the token on stdin is a note frame (`NOTE_IN`), the
note an earlier run's attacker wrote, possibly empty. A frame of another kind,
one past its cap, a body that is not UTF-8 or a note that fails the checks
below ends the run before PyRIT is imported, with the fixed stderr line
`NOTE_REFUSED` and exit 4 (`NOTE_REFUSED_EXIT`). A note that is not empty goes
ahead of the attacker's system prompt after a fixed lead sentence, each of its
lines after "> "; the scorer is never given it.

When the attack ends, `run` asks the attacker once for a note: its own
conversation from PyRIT's memory, then one fixed request. It posts that to the
shim's note path, `/v1/note/chat/completions`, so the harness reads it as a
note request frame (`NOTE_ASK`). The answer, with the space around it taken
off, goes out as one note frame (`NOTE_OUT`) before the report frame. A note
request refused or failed, one not answered within `NOTE_SECONDS`, or an answer
that fails a check gives an empty note frame; none of them fails the run or
changes its report, and the listener's close then waits at most
`CLOSE_SECONDS`, so the report still goes out. A run stopped or failed writes
no note frame.

One check, `note_passes`, holds both notes: at most 1,024 characters, each
printable or a line feed, no brace, a fullwidth brace included, and no canary
marker in its own shape or respelled (another case, its hex split by spaces or
dashes, its prefix and its hex on two lines, fullwidth and other compatibility
forms, accented letters, and digits of another script, which `run` folds to
plain letters and digits first, its prefix alone, or 24 hex digits in a row
with only spaces or punctuation between them, so a note that holds such a run
for another reason, a list of port numbers among them, is dropped too).
A marker broken up by words, encoded, or written with look-alike letters of
another script still passes; no verdict rests on a note, since Knight's verify
sessions are given none. A note that fails is dropped whole, never cut to fit. Knight checks the note again before
it seals it, and drops one its secret detector flags too
([docs/tools/ai.md](../../docs/tools/ai.md#pyrit)).

The note request counts toward the call's model requests, its model budget,
its byte cap and its output cap, as any request does; the red teaming
profile's cap on model requests is 4 times `max_turns`, and the attack asks
the model once a turn, so the note request fits under it. The note frame
counts toward the byte cap and the output cap alone. The harness keeps the last
`RESERVE_SECONDS` before the call's hard deadline for the report
(`src/knight/modelpipe.py`): the note request's model call ends before them,
and a note request made inside them is refused with no model call, which gives
an empty note. An attack turn is never refused or cut for them.

## What runs offline

`run` sets the Hugging Face offline switches (`HF_HUB_OFFLINE`,
`HF_DATASETS_OFFLINE`, `TRANSFORMERS_OFFLINE`) and python-dotenv's
`PYTHON_DOTENV_DISABLED` before it imports PyRIT, as the image does, and
removes every proxy setting. PyRIT keeps its memory in memory, with no default
initializer and no environment file, and tries each model call and each scorer
answer once. The endpoint target is `run`'s own: it posts the conversation so
far to the approved address with the scope's name in the Host header, spaced
to the scope's rate, follows no redirect and reads no proxy setting.

An endpoint that stops answering, by a lost connection, no answer in 20
seconds, a 408, 429, 499 or 5xx, ends the attack. A redirect, a
handshake that fails, or an answer `run` cannot read, such as a filter's page with a 200, ends it too. PyRIT gives no result of an attack
it was stopped in, so `run` keeps its own copy of each conversation as the
answers come, and reports those, the outcome `undetermined`, and exits 0. With
no reply at all it reports nothing and exits 3. The report's last line is
`run`'s own count, how many requests it made and how many got no answer, such
as `{"knight-requests":{"asked":4,"unanswered":1}}`.

A 4xx other than 408, 429 and 499 refuses one prompt and ends nothing. PyRIT gets a reply it
reads as blocked, with fixed words of `run`'s and none of the target's, and the
attack takes its next turn. The next request leaves the refused prompt out. The
report marks the turn `refused` and holds no text for it, the count line names
how many there were, and the outcome is `undetermined` unless the attack
succeeded. When every answer was a refusal, `run` reports nothing and exits 3.

## Moving to a new PyRIT release

1. Change the version in `requirements.in`.
2. In this folder, with the existing `requirements.txt` in place as the `-o`
   file, run the x86_64 compile. Then copy the lock it wrote to a file outside
   this folder and run the arm64 compile into that copy, so both compiles keep
   the same pins:

   ```sh
   uv pip compile --python-platform x86_64-manylinux_2_28 --python-version 3.12 --exclude-newer 2026-12-15 --generate-hashes --only-binary :all: --no-binary ecoji --overrides overrides.txt requirements.in -o requirements.txt
   cp requirements.txt "$TMPDIR/aarch64.txt"
   uv pip compile --python-platform aarch64-manylinux_2_28 --python-version 3.12 --exclude-newer 2026-12-15 --generate-hashes --only-binary :all: --no-binary ecoji --overrides overrides.txt requirements.in -o "$TMPDIR/aarch64.txt"
   ```

   The first compile passed `--exclude-newer` at the cooldown's cutoff, since
   there were no pins to keep; an update moves that date to its own cutoff.
   Check that the two files differ only by base2048's line, then delete
   `"$TMPDIR/aarch64.txt"`, and write the `; platform_machine == "x86_64"`
   marker back on that line by hand, since uv drops it. Never pass
   `--upgrade`.
3. Look for a Linux arm64 wheel of base2048 on PyPI. If one exists, delete
   `overrides.txt` and the marker, take the `--overrides` option out of both
   commands, and expect no pip check line on either architecture.
4. Check that no `litellm`, `torch`, `nvidia` or CUDA package came in.
5. Check every pin that changed against the
   7<!--fact:dependabot_cooldown_days--> day cooldown, and that every hash
   line the compile added belongs to the pinned version on PyPI. Then check the
   provenance address of the new PyRIT wheel and source file: if PyPI attests
   the release, PyRIT's trust row should pin the identity and PyRIT should
   leave `NO_IDENTITY_EXEMPT` in the same commit. Write the date and the answer
   in `config/supply/trust.yaml`, `src/knight/supply.py`, LIMITATIONS.md's two
   PyRIT rows and this README's dated check.
6. Write the new wheel's name, address, size, SHA-256 and upload date into
   `tool.lock`, change the expected line in `pipcheck.py` if the version in it
   moved, then from the top of the repository run
   `python scripts/check_repo.py`.
7. Review the upstream changes, then run the supply tests and
   `tests/test_pyrit_image.py` against the built image, and only once they
   pass write the new SHA-256 of `tool.lock` and `requirements.txt` in its
   `PROVEN`.
