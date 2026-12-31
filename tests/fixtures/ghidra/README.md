# Ghidra exports

Each `.jsonl` file here but `image-true.jsonl` is an export in the form `parse.ghidra_json_v1` reads
(its docstring states it). Each is
written to the form by a short script, from function lists chosen by hand, and
comes from no binary and no Ghidra run.

Each line is `json.dumps(doc, sort_keys=True, separators=(",", ":"))` and one
line feed. Line 1 is the header, then one line per function in (segment,
offset) order, then the trailer, whose `lines` is the count of lines before it
and whose `sha256` is the SHA-256 of their bytes, line feeds included. An
`artifact_sha256` is the SHA-256 of the label `ghidra fixture <file stem>`, the
file name without `.jsonl` (for example `ghidra fixture small`), never of a
real file.

- `small.jsonl`: an x86-64 program that is position independent, with four
  functions in segment 0, their imports (`__libc_start_main`, `memcpy`,
  `printf`, `strcpy`) and their callers, and nothing dropped.
- `dropped.jsonl`: an AArch64 program that is not position independent, with
  three functions over two segments, read in part (`analysis`), with 48 bytes
  of its code in no function; one dropped 5 import names, one holds the
  32 callers a function keeps and dropped 2 more, and the trailer drops no
  function, since a drop there needs a cap of the export reached.
- `url-twin.jsonl`: the twin of `small.jsonl` for a binary that also held a
  URL and a name behind a right-to-left override as import names, written as a
  broken or compromised script would write it: the override name is dropped and
  counted (`imports_dropped: 1`), and the URL stands as an import name, so the
  parser refuses the whole export (the file holds the URL the test reads for).

## One recorded from Ghidra

- `image-true.jsonl`: what the image printed on 2026-12-29 for the action `functions` over `true`, a program of the
  GNU core utilities for x86-64 with its names taken out. It is kept byte for byte, so its `artifact_sha256` is that
  program's own. Ghidra read it in part: `main` is reached through a pointer alone, so its code is counted as unread.

Two exports printed by Ghidra 12.2 outside its image stood here until 2026-12-25. The header took six keys more that day
(`analysis`, `loader`, `code_bytes`, `code_unread`, `error_marks`, `import_lines`), and what those two programs' code comes
to nobody measured, so they were taken out and no number was made up for them. The one above is the image's first.
- `contents.jsonl`: `small.jsonl` as the action `contents` prints it: the header says
  that Function ID ran, and behind the trailer stand lines of each kind, a string
  among them that reads like an order.
