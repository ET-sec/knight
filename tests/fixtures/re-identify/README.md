# re-identify outputs

Made by hand, not recorded: each `.json` file here is a record of the shape
`record` in Knight's own re-identify tool (re-identify/identify.py) gives, and
each program in it holds what `summarize` gives for a facts dict written by
hand, printed as the tool prints it with Python's `json.dumps`, no spaces and a
final line feed, for parse.re_identify_v1 to read. No file comes
from a binary: this host has no Library to Instrument Executable Formats (LIEF),
the library the tool reads binaries with.
The record's four keys and each program's twenty-three are the tool's, in its
order. A section name is the hex of its bytes, and an `artifact_sha256` is the
SHA-256 of the label `re-identify fixture <file stem>`, the file name without `.json` (for example
`re-identify fixture elf-x86_64`), never of a real file.

- `elf-x86_64.json`: an Executable and Linkable Format (ELF) x86-64 program with
  full RELocation Read-Only (RELRO), six sections (the first with no name), no
  resources, and `not_built` for capa, since the image holds no capa yet.
- `pe-x86_64.json`: a Portable Executable (PE) x86-64 program with four resource
  types and capa `ran`, keeping two rule ids and dropping one that is off the
  rule id pattern.
- `macho-arm64.json`: a Mach-O arm64 program, which capa does not read, so
  `not_applicable`.
- `macho-universal.json`: a universal Mach-O file of two programs, x86_64 and
  then arm64 with a capability bit in its processor subtype. Seven bytes that are
  not zero lie in no program and twelve behind the second one. Its programs'
  hashes are of the label above with ` program 1` and ` program 2` behind it.
- `unknown.json`: a file of none of the three formats, of which the tool says its
  size and hash alone; its `after_bytes` is null, not measured.
