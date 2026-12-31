# sqlmap

The image of the web lane's `sqlmap` tool. It runs one detection run of sqlmap on one page of one address and one port the gate approved, each call under its own signed approval, and prints what sqlmap prints. Knight reads none of it: the output is sealed as it came, no finding is made of it, and `knight output` shows it to the operator.

## What it holds

| File | Version | Upstream | License |
|------|---------|----------|---------|
| sqlmap's own source | 1.10.12, commit `0e3c13741aecc42dce4536d8a11d832c074d0fb5`, 2026-12-03 | https://github.com/sqlmapproject/sqlmap | GNU General Public License (GPL) version 2 or later, `GPL-2.0-or-later`, with upstream's clarifications |
| `scan.py`, Knight's wrapper and the image's entry point | Knight's own | this repository | Apache-2.0 |

## The license

Copyleft source: upstream's own, unmodified.

Knight ships neither sqlmap nor this image: `knight tools install` builds it on the user's own machine from upstream's source, as nmap's is. sqlmap's license file reads a program that runs sqlmap and parses its results as a derived work, and one that simply shows its raw output as none. This image and its profiles do the second: `scan.py` hands the text through and `kept_output_v1` reads nothing out of it. Whether that is enough is a question for counsel, and it is open.

## How it is held

Upstream signs no release, so `config/supply/trust.yaml` gives it a row of kind `none`, and it is on `supply.NO_IDENTITY_EXEMPT`: `tool.lock` pins the source tarball by address, SHA-256 and size, and `Dockerfile` fetches it by one `ADD --checksum` line. GitHub packs that tarball when it is asked for, so a change in how it packs would change the hash and stop the build.

## The wrapper

`scan.py` takes its flags from the profile, refuses any value off its form before a request, and runs one command with no shell and nothing on standard input:

- One request at a time, with the pause of the scope's rate before each (`--delay`, `--threads 1`), no retry (`--retries 0`), and no redirect followed (`--ignore-redirects`).
- The page is asked at the approved address, with the target as the Host header. The page names a query to test, such as `/item?id=1`.
- Detection alone. No switch that reads data, dumps a table, writes a file or runs a command through an injection is passed.
- sqlmap offers to report its own crash to its maker's GitHub, and `--batch` does not answer that question. It reads the answer from standard input, which is empty, and takes that for no.
- The last line of the output is Knight's own, and says whether sqlmap ran to its end or was cut by the clock. A run that was cut is kept all the same.

The image holds no trust store, so it speaks http alone.
