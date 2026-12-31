# ghidra

Knight's Ghidra image for the reverse engineering lane (milestone M7): the National Security Agency's Ghidra 12.2, run headless, which imports one binary, analyses it and runs a script over the result. The gate refuses `ghidra` until the catalog holds it as `current`, and a test lets the catalog say so only when the profile names what was measured on knight-re.

**This folder lands together with that profile, not before**. `knight tools install` builds every folder that holds a tool lock, and the daily scan builds every folder that holds a Dockerfile, so an earlier landing would make every operator, every continuous integration (CI) lab job and every daily scan fetch 708 MB for a tool the gate refuses.

## What it holds

| Part | Version | Upstream | License |
|------|---------|----------|---------|
| Ghidra, the release zip | 12.2, released 2026-10-22 | https://github.com/NationalSecurityAgency/ghidra | Apache-2.0; the `GPL/` folder of the zip holds separate programs under the GNU General Public License (GPL), shipped as upstream ships them |
| Gradle, in the build alone | 9.9.4, released 2026-12-10 | https://gradle.org | Apache-2.0 |
| guava, in the place of the one in the zip | 33.7.2, released 2026-09-29 | https://github.com/google/guava | Apache-2.0 |
| `gradle-signing-key.asc` | Gradle's current public signing key, made 2026-08-14 | https://gradle.org/keys/ | published by Gradle Inc. |
| `check/KnightDecompileOne.java` | Knight's own | this repository | Apache-2.0 |
| `export/`: `entry.sh`, four Ghidra scripts and their two lists | Knight's own | this repository | Apache-2.0 |
| In-image wrapper | Knight's own | [sandbox/wrapper/](../../sandbox/wrapper/README.md), built from source in the `wrapper` stage on the `golang` builder nmap's and naabu's images use | Apache-2.0 |

Copyleft source: upstream's own, unmodified.

**What the image leaves out of what it is built from**, since each has a published hole and Ghidra 12.2 is the newest release:

- **The service wrapper of Ghidra's server** (`Ghidra/Features/GhidraServer/data/yajsw-stable-13.18`), which holds an old netty. No call starts a server.
- **guava 32.1.3**, a library Ghidra needs. guava 33.7.2 stands in its place under its own name.
- **The packages `login` and `passwd` of the base**, and with them programs that run as root whoever starts them. Nothing in the image logs in. `su` belongs to another package and stays.

None of these is of the `GPL/` folder, and no file of the release is edited. So four lists of the release still name the old guava: `bom.json`, `classpath.frag` of the server, and `Module.manifest` and `LICENSE.txt` of `Ghidra/Framework/Generic`; `bom.json` names the wrapper's parts too. The new guava has the license the old one had. The build stops when one of the first two is not where it was, or when a second guava lies anywhere, so a later Ghidra that mends either is seen, and the step goes out then.

The image Knight runs is built from `eclipse-temurin:25-jdk-noble`, a Java Development Kit (JDK) base: Ghidra 12.2 asks for Java 25 or later. The native programs for arm64 are built on `buildpack-deps:noble`, which carries the C and C++ compilers, so nothing is installed. Both bases are pinned by the digest of a multi-platform index that lists linux/amd64 and linux/arm64.

Version 12.2 is the one to hold: REA 7.1.0 and ghidriff 1.1.0, the two tools that will drive this Ghidra, both work with it.

## How it is held

Ghidra's release carries one zip and no signature, so `config/supply/trust.yaml` gives `ghidra` a row of kind `none`. Instead:

- `tool.lock` pins both zips, Gradle's signature and guava by SHA-256 and size.
- `Dockerfile` fetches each by one `ADD --checksum=sha256:` line naming that address and hash. The Docker build refuses a file whose bytes differ.
- `supply.pin_problems` refuses any other `ADD` (`_checked_adds`), any `RUN` without `--network=none` as its one flag (`_sealed_runs`), any `RUN` that names an address or a fetching program, and any base not pinned by digest.
- Nothing is fetched at run time.

The hashes, each with the second place to compare it:

- `ghidra_12.2_PUBLIC_20261016.zip`: `2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67`; second source: the SHA-256 in the release notes of Ghidra 12.2 on GitHub.
- `gradle-9.9.4-bin.zip`: `b2e9488498a2495d12f499d55c9a16fc48b1961ef051d384e13276e333de9f9b`; second source: the `.sha256` file services.gradle.org publishes beside the zip. Signed by the key with fingerprint `EA96F38569C044AAEF7FCF732887F479B0B9771A`, through its signing subkey `F3FF33E96F18AA62DD580F9651FBF517CE6D6B80`, as Gradle's own page lists it: https://gradle.org/keys/.
- `gradle-9.9.4-bin.zip.asc`: `7a07590a1bf2663451b3d2b06423fc5e2a88fb292e736b820808767696d07c65`; second source: the signature itself, which must verify over the zip with that key.
- `guava-33.7.2-jre.jar`: `b530942257fb935f8b2cfaa5f8eb5bd59c555fd8e8d01b8ce98912e077ea606c`; second source: the `.sha256` file Maven Central publishes beside it. It is signed too, by the key with fingerprint `BDB5FA4FE719D787FB3D3197F6D4A1D411E9D1AE`, and the build does not check that signature.

Gradle signs its zip, and the build checks that signature: the `unpack` stage runs `gpgv` with `gradle-signing-key.asc` as its only key, before anything opens the zip. It passes as Knight's host check, `supply.verify_openpgp`, does: a zero exit, none of the statuses in `supply.REFUSING_STATUS`, and one good, valid signature whose primary key is the one above. A bad signature, another key, or an expired or revoked key stops the build.

All three releases were past the 7<!--fact:dependabot_cooldown_days--> day cooldown when they were pinned: Ghidra 12.2, pinned on 2026-12-22, came out on 2026-10-22 and cleared it on 2026-10-29, Gradle 9.9.4, pinned on 2026-12-27, came out on 2026-12-10 and cleared it on 2026-12-17, and guava 33.7.2, pinned on 2026-12-30, came out on 2026-09-29 and cleared it on 2026-10-06.

A trust row holds one signer for the whole tool, and Ghidra has none. It installs by the maintainer's order of 2026-12-27 to turn on every tool: `supply.ORDERED` holds `ghidra` by its fingerprint, every hash `tool.lock` names, and the install takes Ghidra's zip and guava by their pinned SHA-256 alone. A lock that names another file is refused until a person writes the new line there. No call can use it yet, so the install leaves it out unless you ask: `knight tools install --also ghidra`.

## How it runs

- The entrypoint is Ghidra's `support/analyzeHeadless`. Knight starts the in-image wrapper in its place only for a call whose profile declares `output`; the wrapper checks the binary's size and hash and hands it on standard input. `analyzeHeadless` itself imports a file and reads no standard input, so the profile names `/opt/knight/export/entry.sh`, the export entry below, as its program.
- `analyzeHeadless` and the `launch.sh` it calls are bash scripts and Ghidra needs a JDK, so the shells and the JDK stay in this image, unlike Knight's Python images.
- The heap is 2 gigabytes (GB), set by `GHIDRA_HEADLESS_MAXMEM`, the name 12.2's launcher reads. The profile's memory limit comes from a measured run of this version.
- `JAVA_TOOL_OPTIONS` sets `user.home` to `/tmp`. The image runs as user 65534, whose own home does not exist, and the launcher's first Java process reads no properties file of Ghidra's. Java names the variable in one line on standard error.

## Two architectures

The zip ships native programs for Linux on x86-64 and none for Linux on arm64. On amd64 the image uses the shipped ones. On arm64 the `natives` stage builds five from the sources in the zip, with Gradle offline and no network: `decompile`, `sleigh`, `lzfse` and the two GNU demanglers. Any other architecture stops the build with one fixed line.

Gradle 9.9.4 is newer than 9.8.0, the version upstream's own wrapper file names, and above the 9.1 that Ghidra 12.2 asks for. It took the place of 9.8.0 before any image was built, because Gradle's makers published holes in 9.8.0 and mended the last of them in 9.9.4. By reading, none of them reaches this build, which has no network and one user. That 9.9.4 builds the arm64 natives offline is still to be shown; if it cannot, the arm64 image waits.

## The decompile check

`check/KnightDecompileOne.java` decompiles every function of the imported program, with a limit of 30 seconds each, and prints one line, `knight-decompile ok=<n> failed=<n>`. It prints no name, address or text from the binary. After the image is built, run it with Knight's own container flags, a read-only root and a `noexec` `/tmp` among them, and these arguments:

    /tmp check -import /usr/bin/true -postScript KnightDecompileOne.java -scriptPath /opt/knight/check -deleteProject -max-cpu 1

A pass is `failed=0` and an `ok` above zero, on each architecture.

## The export

`export/entry.sh` is the program a call starts. It reads one binary on standard input, takes one word, `functions` or `contents`, and prints one export on standard output, whole or not at all. What follows is the export of the functions, which both print; [the contents](#the-contents) stand behind it. `parse.ghidra_json_v1` in `src/knight/parse.py` states the form to its last byte and reads it.

**What the header says beside the binary's hash:** how the look ended, which loader took the file in, and how much code there is.

- **`analysis` is `finished` or `in_part`.** A run whose time ran out gives no export at all. `in_part` is an export with its name on it: an analyzer failed, which Ghidra 12.2 only writes to its log before it calls the analysis a success, or the import logged an error, or the decompiler gave no answer about a jump worked out while the program runs, or executable bytes of the file were laid out nowhere. `KnightAnalyzers.java` puts a listener in the place of Ghidra's logger for the first and reads the log back for the second, since the import is over before a script runs. `KnightAsk.java` asks the decompiler once more for the third (below). `KnightExport.java` holds what was loaded to the file's own headers for the fourth. A harmless error makes it `in_part` too.
- **A decompiler that crashes is heard only because it is asked again.** The analyzer that finds where a `switch` goes hands functions to Ghidra's decompiler, a native program. When that crashes or runs past its time, Ghidra 12.2 drops the function and writes nothing anywhere (issues 10133, 10035 and 10066), and the code behind the jump goes missing. So after the analysis `KnightAsk.java` asks the decompiler once more, set up in the same way, about each function that holds a jump whose target is worked out while the program runs, whatever targets Ghidra holds for it, since the constant analyzer writes down guesses. The first that gets no answer in 30 seconds, or an answer that names a target the jump does not have, makes the export `in_part`. It begins no new question after 60 seconds, and each function with a `switch` is decompiled a second time, so a large honest program can end as `in_part` too. A decompiler that answers and is wrong is not seen.
- **A program for a 32 bit ARM processor is always `in_part`.** In a stripped program of the short Thumb instructions Ghidra 12.2 finds far fewer functions than there are, and says nothing of it (issue 10200). What it misses is the Thumb code itself, so what it found cannot tell whether there is any. The parser refuses such an export that says `finished`.
- **`loader`** is ELF, PE or Mach-O. Bytes taken in as raw code have no word and give no export.
- **`code_bytes`** is the executable bytes Ghidra laid out, and those of the file, zeros apart, that it laid out nowhere. A byte counts as code when the file's own headers say so, whatever Ghidra calls it, so constants beside the code count too. **`code_unread`** is how many of them stand in no function.
- **`error_marks`** is how many places Ghidra marked as errors: bytes it could not read as an instruction where the code goes on, or a relocation it could not do. **`import_lines`** is how many lines its loader's messages took, a table it could not read among them. An honest file can have both, so they turn no word. Eight imports by hand of small honest programs took 14 to 19 lines and logged no error; nobody has counted the marks of one yet.
- **An ELF object file is always `in_part`,** and so is each Linux kernel module, which is one: it has no segments, so what was loaded can be held to nothing. A Mac object file has a segment and can say `finished`.
- **What it does not hear:** an analyzer can also leave a word in Ghidra's own message log, which is emptied when the analysis ends. An honest program can leave one there too, so it is not counted.

**What a function line holds:** its address, its size, the imports it calls with the count of call sites, and the addresses of its callers. **What no line of the export holds:** a function's name, a string or a comment of the binary, decompiled text, a path or a time. An import's name is written only when it is a C identifier of at most 64 characters; any other is counted.

- **A stub is no function.** Ghidra calls a stub that only jumps on a thunk, as each entry of an ELF file's procedure linkage table is. It gets no line, and a call to it counts as a call to what it stands for.
- **A function Ghidra did not find is not counted.** In a stripped program one that is reached only through a pointer can stay unfound, `main` itself among them ([known-gaps.md](../../docs/engineering/known-gaps.md)). `functions_dropped` counts only what the export cut, and `code_unread` the executable bytes in no function, a hidden one's with the padding.
- **One program, or none.** Ghidra takes over twenty kinds of file, and of one that holds many programs it takes one, or lays all of them in one place, and says nothing. So the entry lets through only a file that starts as an ELF, a Windows or a little-endian Mac program does, and the script holds the kind Ghidra saw to the same three. A universal Mac file goes on only when its table names one program, and that one is looked at too. A Mac program's load commands are followed as Ghidra will follow them: one that carries others is refused, and so is one that two readers could follow in two ways. The rule is written once, in `tests/program_cases.py`, with a table of made-up files this entry is held to. As a second lock the script asks the two questions Ghidra's own loader asked. Ghidra 12.2 reads no universal table of the 64 bit form, so such a file ends as not imported. For a universal file of several programs the refusal says how to split it (`lipo` or `llvm-lipo`).
- **An export of no function is refused.** It would read as a file with nothing in it.
- **Known names first.** Of a function's imports it keeps the knowledge base's own names first, then the rest up to the cap, so junk names cannot push out the ones that matter. A compiler's checked form of a call, such as `__printf_chk`, is a name of its own that the knowledge base does not list. `export/sinks.txt` holds those names, and a test holds it equal to `config/kb/`. Whatever ranks a record says incomplete, never clean, while a dropped count is not 0.
- **A Mach-O name loses its first underscore,** which the format puts before every C name, so `_memcpy` is `memcpy` here too.
- **Each analyzer is on or off by name.** `export/analyzers.txt` lists every analyzer Ghidra 12.2 offered for the files it was read from. One the list does not name is turned off, so a new release cannot add one unseen. What gives names runs for the action `contents` alone, since the export of the functions holds none: Function ID, the reader of the debug information a compiler leaves in the form Debugging With Attributed Record Formats (DWARF), and three demanglers, one of which starts a native program on names the binary chose. `analyzers.txt` says why the others are off.

**Everything a call writes is meant for one new folder under `/tmp`.** Ghidra 12.2 keeps a cache in `/var/tmp`, whatever its home folder is, and a call's root is read only. So the entry names a place in that folder for the cache (`XDG_CACHE_HOME`), for the settings (`user.home`) and for Java's short-lived files (`java.io.tmpdir`). That Ghidra follows all three is read in its source and not yet seen in the image.

**Ghidra's own word is not trusted.** Version 12.2 writes its log to standard output and exits 0 when an import or a script fails. So its output goes to standard error, cut to 1 MiB, and the export counts only when the script gave the file its name as its last act.

| Exit code | What it means |
|-----------|---------------|
| 2 | Ghidra did not import or analyse the file, or something failed on the way |
| 3 | Another word than `functions` or `contents` was given, or none |
| 4 | No binary arrived on standard input |
| 5 | The analysis ran past its 900 seconds, or the import, the analysis and the export together past 1,140 |
| 6 | The file holds more than one program |
| 7 | The file holds other programs inside it: a kernel collection, an older kernel with its drivers, a core dump |
| 9 | The file is of a kind the export does not describe, by its first bytes, or by the kind or the processor Ghidra names, or its headers do not agree with each other |
| 10 | The export passed its cap of 16 MiB, or the contents theirs of 40 MiB |
| 11 | The file's table of programs is in the reversed byte order |
| 16 | The binary is larger than 64 MiB |
| 17 | Ghidra found no function in the file |
| 18 | The strings and the code of the action `contents` could not be written out |

A number means the same here as in re-identify, or nothing there. The call's reason says it in Knight's own words (`parse.GHIDRA_ENDINGS`). No refusal says that a file is clean: it was not looked at.

## The contents

The action `contents` prints the export and behind it what the program holds (`export/KnightContents.java`), one line of JSON each:

| Kind | What a line holds | Room |
|---|---|---|
| `string` | a string Ghidra found, up to 4,096 characters, and its address | 8 MiB |
| `type` | a structure, a union, an enumeration, an alias or a function's signature, with up to 1,024 parts | 4 MiB |
| `call` | one function that calls another; one of another library has no address (`to` is null) and `outside` is true | 4 MiB |
| `reference` | one place that refers to another, and how | 8 MiB |
| `code` | a function's name, signature and code, turned back into C, up to 256 KiB | 15 MiB |

- **These lines are a stranger's words.** A string can be written to read like an order or like a finding. So every line is printable ASCII, with each other character and each quote escaped, and Knight's parser counts the lines by how they start and never decodes one. They are sealed as evidence. The record and the report hold their counts and their hash.
- **Nothing is left out without a word.** Each kind has a room of its own, so a program full of strings cannot push out its code. The last line counts what did not fit or did not come in time, and the functions the decompiler gave no code for. A cut text says its whole length.
- **A string inside a structure** gets no line of its own, and neither does one in memory Ghidra gave no type.
- **The code is Ghidra's reading** of the program and no source of anybody's.

## Still owed

An image of this folder has been built for x86-64, and both actions ran in it over one small program with no network, a read only root and no rights, under Docker's own runtime and not under gVisor. Before `ghidra` can leave `proposed`: the build on both architectures, the arm64 natives among them; the decompile check on each under Knight's container flags; and a Grype scan of the image and of the toolchain base with no fixable Critical or High finding.

The first export the image printed is recorded under `tests/fixtures/ghidra/` and the parser reads it. Before `ghidra` turns current, one run is made with an analyzer that throws, one with a decompiler that ends at once, over a small program whose `switch` can start from three known numbers, one over a stripped Thumb program and one over a file with a segment at a place Ghidra cannot load, and all four say `in_part`. One more runs over a function that goes on into bytes no processor reads, and one over a file whose dynamic table points past its end: the first must raise `error_marks` and the second `import_lines`. What honest programs show in the measuring run says whether either count can turn the word later.

The profile says `NOT MEASURED` until its memory, its `/tmp`, its processes and its time are. `tests/live/test_ghidra_memory_live.py` measures them on knight-re, run by the maintainer and never by an agent, with programs of Knight's own (`tests/bigelf.py`) of 64 kibibytes, 8 and 64 mebibytes. It opens at `KNIGHT_RE_MEMORY=the-maintainer-said-yes` alone, which says that the maintainer agreed to fill the machine's memory, and the part that runs Ghidra wants the image's full id in `KNIGHT_GHIDRA_IMAGE` too. It prints the line that takes the place of `NOT MEASURED` in `profiles/re/ghidra.export.yaml`.

## A new Ghidra release

1. The daily freshness check names a new release and the day it is old enough. Choose a release at least 7<!--fact:dependabot_cooldown_days--> days old, and one REA and ghidriff both work with.
2. Compare the zip's SHA-256 with the one in the release notes, and check whether the release now carries a signature: if it does, `ghidra` needs no line in `supply.ORDERED` once Knight can check it. Until then the new lock wants its new line there.
3. Read `application.java.min` and `application.gradle.min` in the release's `Ghidra/application.properties`, and move the JDK base or Gradle when they ask for more.
4. For another Gradle, read which key signed it at https://gradle.org/keys/. Take no release whose key Gradle has revoked: the build refuses it, as `supply.verify_openpgp` does. Then change `gradle-signing-key.asc`, the fingerprint and the `gpgv` line the `unpack` stage compares.
5. Change the address and SHA-256 together on the `ADD` lines, in `tool.lock` and in this file, with the version, the size, the release date and the folder names the `unpack` stage moves.
6. Read whether the release mends issues 10133, 10035, 10066 and 10200. `KnightAsk.java` and the rule on 32 bit ARM programs in `KnightExport.java` stand for 12.2: the first stays while a decompiler that dies leaves no word in the log, and the second goes once a stripped Thumb program gives its functions.
7. List the analyzers the new release offers for an ELF, a PE and a Mach-O file, and give each new one its line in `export/analyzers.txt`.
8. Check that the natives the zip ships and the five the `natives` stage copies are still the full set.
9. Run `python scripts/check_repo.py` and `tests/test_ghidra_folder.py`, then build the image and run the decompile check on both architectures.
10. Measure again, since what was measured on the last image says nothing of this one: `tests/test_artifact.py` fails while `ghidra` is current and the `MEASURED` line of its profile names another folder than this. Put the catalog's `status` back to `proposed` until `tests/live/test_ghidra_memory_live.py` has run on the new image.
