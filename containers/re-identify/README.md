# re-identify

Knight's re-identify image for the reverse engineering lane (milestone M7). It
reads one binary from standard input with LIEF and prints one JSON object: the
binary's format (`elf`, `pe`, `macho` or `unknown`), its architecture and word
size, its hardening flags (position independent, stripped, non-executable
stack and heap, stack canary, fortify and, for ELF, relocation read-only), its
sections and, for a PE, its resource types, with the SHA-256 of its bytes.

No string from the binary is decoded into the output. A section name goes out
as the hex of its bytes, cut to 64 bytes, and every other value is a number, a
bool or a word from a fixed set. Every list is capped at 64 entries, but
for capa's rule ids at 256, stdout at 256 KiB, and one analysis at 600 seconds. On any error the reader prints one
fixed line on stderr, naming no byte of the target, and exits with a number of
its own (the table under Endings).

Both lists say when they were cut: `sections_capped` and
`pe_resource_types_capped`.

False also means the reader could not see. A file of none of the three formats
says `unknown`, and false for all five flags. A statically linked ELF says no
canary and no fortify, since only dynamic names are read, and a PE always says
no fortify. Only `relro` has a word for it, `n/a`, which every file but an ELF
says, and an ELF with no program header, such as an object file. Read no false
flag as a missing protection. A true flag is the file's own word too: it says
what the file asks for or names, not that the program is safe.

An ELF's `sections` and `stripped` are its section table's word. Linux loads a
program by its segments and never reads that table, so a file can list no
section that is writable and executable and still have such a segment.
`wx_segment` is the loader's side of it, read by hand from the headers the
loader reads: an ELF's loaded segments, every section of a PE, and a Mach-O's
segments with the protection they start with. True says that some memory of the
program is writable and executable from its first moment. False says that no
header asks for it; a program can still ask for such memory while it runs, and
an ELF whose stack is executable is `nx` false, and in an old 32 bit program
with no row for its stack its data can be executable too. A PE whose sections
are said to lie closer than 4,096 bytes is true whatever its table says, since
Windows is said to map such a file whole; some drivers and firmware are built
so. Unlike the five flags above, true is a warning here and no protection.

A file that holds other programs inside it, with no table that names them, is
refused in a line of its own: a kernel collection, an older Mac kernel with its
drivers linked in, a core dump. A Mac program whose load commands could be
walked in two ways is refused as read in part. The rule and its table of
made-up files are in `tests/program_cases.py`; REA's driver and Ghidra's export
entry are to be held to the same table.

## Every program of a file

A universal Mach-O file is a short table and then whole programs, one for each
processor type. LIEF hands back one of them, so `record` reads the table and
each program's own headers itself, and asks LIEF once for each. The output says:

- of the file: its SHA-256, `container` (`single` or `universal`) and
  `outside_bytes`, the non-zero bytes in no program;
- of each program, up to 16: its place, size, SHA-256 and processor,
  `after_bytes`, and all the reader says of a file of one.

`after_bytes` counts the non-zero bytes past the end of what a program's
headers describe, where a second program could hide. It is null, not measured,
for a file of none of the three formats. Every file that is no universal one is
a list of one program, which is the whole file.

Neither count shows a program laid inside a segment, or in a gap between two
parts the headers describe: 0 in both never says that a file hides nothing.

A file is refused whole, with the place in the table, when the table or a
program is not what it says:

- the table is in the reversed byte order, or names no program or more than 16;
- a program lies outside the file, over the table or over another, or does not
  start as a plain Mac program does, such as a universal file inside one;
- its processor is not the table's, or the table names one twice;
- it cannot be read whole, or says it ends past its own end, since that would
  cover what lies behind it.

An ELF is held to its own end as well. So a separate Linux debug file, as
`objcopy --only-keep-debug` makes one, is refused as read in part: its headers
still describe the parts that were taken out.

A Java class starts with the same four bytes and has its version, 45 or more,
where the count of programs would be. From 45 on it is a table only when an
entry points at the start of a plain program. So a table of
45 entries or more whose programs are archives, and no plain programs, reads
`unknown` with a null: that is no word that it is clean.

## A file read only in part

LIEF 1.0.0 hands back whatever it had read when it stopped. The object carries
no mark of it: LIEF says so in its log alone, where a harmless remark and a
lost section table look alike and the target's own names are quoted, so the log
stays off. The reader counts instead. It reads the file's own headers itself
and refuses the file, in one fixed line, unless LIEF handed back every part:

- ELF: the sections, the segments, a dynamic table that reaches its end, and
  the dynamic symbols the section header claims. LIEF may work out too few of
  those for a very large library, so such a file is read once more, counted by
  the section header alone;
- PE: the sections, the data directories, the load configuration (the canary
  flag is read from it), and the resource types;
- Mach-O: the load commands, the sections of every segment, and the symbols of
  the file's own table, not those LIEF adds from others.

Headers that cannot be followed are refused as well: cut short, past the end
of the file, of a size LIEF does not read, with a section name outside its
table, with two symbol tables, or, for a PE, with a section whose bytes reach
past the end of the file. An ELF with no section table at all is whole without
one, and a list the reader itself cuts at 64 is compared before the cut. An ELF
that holds only debug information, whose dynamic table was taken out, is
refused for the same reason. So is a PE that claims over 30 data directories:
LIEF reads no more; an honest one has 16 or fewer.

**What is still not seen.** An ELF with no section headers does not say how
many dynamic symbols it has, so a list cut short passes when one symbol was
read. A symbol LIEF read but whose name it could not read is counted, and a
missing `__stack_chk_fail` then says no canary. Nothing below the first level
of the resources is counted, nor the inside of a load configuration, nor what
relocations and imports hold. And a file can be whole and still lie: these
counts are the file's own word.

## Endings

| Exit | Why |
|------|-----|
| 0 | the record is on stdout |
| 1 | the watchdog ended a hang, or Python itself failed |
| 2 | unreadable |
| 3 | usage |
| 4 | no input |
| 5 | deadline |
| 7 | kernel collection |
| 8 | read in part |
| 9 | another kind |
| 10 | output over its cap |
| 11 | reversed table |
| 12 | program count |
| 13 | program place |
| 14 | no plain program |
| 15 | processor |

"Another kind" is a file LIEF names as something else, such as a Windows
object file.

## How it gets its binary

The binary never has a path in the container. Knight's in-image wrapper takes
the bytes on its control stream, checks their size and SHA-256 against the
call's, and hands them to `identify.py` on standard input. The reader takes no
argument, opens no file and refuses an empty input. Knight hands a tool at most
64 MiB, so a larger binary never reaches it. The entrypoint stays
`identify.py`; Knight starts the wrapper only for a call whose profile declares
`output`.

After the install the Dockerfile removes pip (the command and the package),
ensurepip with the pip wheel it bundles, and every shell (`sh`, `bash`,
`dash`, `rbash`), as `containers/crawler/` does, and the build fails if pip or ensurepip
is left.

| Part | Origin |
|------|--------|
| LIEF | Third party: [lief-project/LIEF](https://github.com/lief-project/LIEF), Apache License 2.0 (its wheel's `METADATA`: `License: Apache License 2.0`), version 1.0.0 and hashes pinned in `requirements.txt` |
| `identify.py` | In house: the reader, the typed output and the limits |
| In-image wrapper | In house: [sandbox/wrapper/](../../sandbox/wrapper/README.md), built from source in the `wrapper` stage on the `golang` builder nmap's and naabu's images use |
| Base image | `python:3.15-slim-trixie`, pinned by digest in `Dockerfile` |

## capa

capa is not in this image. The flare-capa 10.0.0 wheel (Apache License 2.0)
ships no rule files, and capa matches nothing without them. Bringing them in
would be a second artifact kind in a folder held by PyPI hashes alone, which is
not decided, so the image holds LIEF alone for now. `identify.py`
reports `capa` as `not_built` for an x86 or x86-64 ELF or PE, the binaries
capa reads, and `not_applicable` for every other. Until it is in, Knight's
`parse.re_identify_check` refuses a record that says capa ran. Once it is, a
record keeps at most 256 rule ids and counts the rest.

## Two architectures

`requirements.txt` keeps the hashes of two of LIEF 1.0.0's files alone, the
`cp312-abi3` manylinux wheel for x86_64 and the one for aarch64, both named in
`tool.lock`, so pip installs the right one on either architecture and can take
no other. The base digest is a
multi-platform index that lists linux/amd64 and linux/arm64.

## What is unsigned

Both LIEF 1.0.0 wheels `tool.lock` names, and they are all the image installs:
LIEF declares no dependency. Read on 2026-12-22, PyPI's provenance address
answers 404 for each wheel, and PyPI lists provenance for none of the
release's 77 files. LIEF signs its source tag `1.0.0`, which covers no wheel.
It installs by the maintainer's order of 2026-12-27 to turn on every tool:
`supply.ORDERED` holds `re-identify` by its fingerprint, both wheels' hashes, and
pip checks each wheel against its pinned SHA-256 alone. A lock that names
another wheel is refused until a person writes the new line there. On a Mac
the install takes it with the other tools; on any other machine only
`--also re-identify` does.

## Where it runs

The catalog holds `re-identify` as `current` by the maintainer's decision of
2026-12-31, before its limits were measured, and a call to it runs on knight-re
alone. Its profile gives the container no network at all, and the tool is passed no
argument: it needs neither, and each would be a way for a hostile file's
reader to reach out or be steered.

The tool joined `knight tools install` before any image of it was built, so the
first install is also the first build.

## Still owed

`identify.py`'s `read` is the one function that calls LIEF, and no unit test
runs it with LIEF: the tests give it a stand-in with the names LIEF's source
has. A wrong name would make every real binary exit 2 while the tests pass. An
image of this folder has been built for x86-64. `re-identify` was turned on before
the rest of this list was done, so it is owed still:

- the image built for linux/amd64 and for linux/arm64;
- in each image, under Knight's container flags, one x86-64 and one arm64
  binary of each format (`elf`, `pe` and `macho`) read, each exiting 0 with the
  format, architecture and flags it is known to have, and its output taken by
  `re_identify_v1`;
- a very large ELF library, of over 3,000 dynamic symbols, and a few hundred
  ordinary programs described and not refused as read in part, which is the
  first proof of the count rule on LIEF's own answers;
- a Grype scan of each image with no fixable Critical or High finding.

## A new LIEF release

1. Change the version in `requirements.in`.
2. In this folder, in a throwaway virtual environment that holds pip-tools,
   run the command that wrote `requirements.txt`:

   ```sh
   pip-compile --allow-unsafe --generate-hashes --no-strip-extras --output-file=requirements.txt requirements.in
   ```

   Then keep the hashes of the two wheels the image installs and no other, and
   put back the comment that names them. Dependabot's raise lists every file of
   the release, so it needs the same cut: a test holds the two lists equal.
3. Check the new version against the 7<!--fact:dependabot_cooldown_days--> day
   cooldown: the Python Package Index must show it uploaded at least that long
   ago.
4. Check on the Python Package Index that every hash line belongs to the
   pinned version, and that the x86_64 and aarch64 `cp312-abi3` manylinux
   wheels are among them.
5. Read `https://pypi.org/integrity/lief/<version>/<wheel>/provenance` for
   both wheels. If PyPI now serves an attestation, take the
   tool's line out of `supply.ORDERED` once Knight can check it.
6. Update `tool.lock`: the version, the release date and both wheels' name,
   SHA-256, size and address. Then write the new fingerprint in
   `supply.ORDERED`.
7. Run `python scripts/check_repo.py`, then the re-identify tests, then build
   the image and run it on one x86-64 and one arm64 binary.
