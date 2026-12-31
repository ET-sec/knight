# REA's answers

Written to the form, not recorded from REA, but for `image-true.txt`: each other `.txt` file here is an output
in the form `parse.rea_evidence_v1` reads (its docstring states it), written by
a short script, and comes from no binary and no REA run.

The first line is the driver's. What follows is REA's answers, one per line, with
the fields that REA 7.2.0's published schemas name and only those the driver
reads: to `open_binary` and `binary_overview` first, when the action has Ghidra
behind it, and then to the questions the line counts under `asked`. The parser hashes them
and never decodes them. An `artifact_sha256` is the SHA-256 of the label
`rea fixture <file stem>` (for example `rea fixture elf-x86_64`), never of a
real file.

- `image-true.txt`: recorded. What the image printed on 2026-12-29 for `binary_overview` over `true`, a program of the
  GNU core utilities for x86-64, kept byte for byte, so its `artifact_sha256` is that program's own. In it REA names a
  workflow of its own as the source of the overview, and Ghidra one level deeper.
- `elf-x86_64.txt`: an x86-64 program with 12 functions, 34 strings and three
  segments.
- `no-arch.txt`: a U-Boot image (`uimage`, a format of REA 7.2.0's own list)
  another engine behind REA names no architecture for and gives no segment list
  of, so the line says `other`, `unknown` and `null`. With Ghidra behind it REA
  7.2.0 always gives a list, so `null` beside `ghidra` is refused.
- `functions.txt`: the same program asked about its functions. The cap was reached
  after two of them, one answer was too large, and the line names the function to go
  on from.
- `program-file.txt`: a Linux program REA read by itself, with no Ghidra, so the
  counts are `null`. It refuses the questions for Windows, Mac and .NET files, and
  one that builds on a refused answer was not asked.
- `line-inside.txt`: a binary that steers REA's answer. The first of the two
  answers is a whole well-formed line for another file; the second holds it as the document's
  name, and has a segment named with an order to a model.
