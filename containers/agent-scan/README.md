# agent-scan

Knight's image of Snyk Agent Scan, the catalog's `mcp-scan`, built locally by
`knight tools install` from this folder, the way the garak image is. It is
tagged `knight-agent-scan:<first 16 hexadecimal characters>` of a hash over
every file in this folder, `tool.lock` included, and the full hash goes in the
image label `knight.src`, which Knight checks before it reuses a local image.
Knight refuses to build this folder while it holds `__pycache__`,
`.dockerignore` or a symbolic link, so delete cached bytecode first.

The image can run the tool's inspect mode only, against one network Model
Context Protocol (MCP) server, with no token and nothing sent to Snyk's
service.

The Python Package Index (PyPI) publishes no attestation for the release
(checked 2026-12-22 on the provenance address of the 0.7.4 wheel and source
file, and 2026-11-13 on those of 0.6.11), so the trust row of `mcp-scan` pins no
signer identity and the tool installs as a tool exempt by name
(`NO_IDENTITY_EXEMPT` in `src/knight/supply.py`), on garak's conditions. What
holds it is `requirements.txt`: every requirement, snyk-agent-scan and the MCP
library included, pinned by version and by the SHA-256 of each file, and pip
runs with `--require-hashes` and `--only-binary=:all:`.

| Part | Origin |
|------|--------|
| snyk-agent-scan | Third party: [snyk/agent-scan](https://github.com/snyk/agent-scan), Apache-2.0, version and hashes pinned in `requirements.txt` |
| The MCP library and the rest of the tool's requirements | Third party, from PyPI, versions and hashes pinned in `requirements.txt` |
| `stdio_stub.py` | In house: copied over the MCP library's stdio client, which it replaces with one that refuses |
| `mcp_client.py` | snyk-agent-scan 0.7.4's `agent_scan/mcp_client.py` with seven changes of Knight's, copied over the installed file; Apache-2.0, as upstream |
| `mcp_client.patch` | In house: the diff of `mcp_client.py` from the 0.7.4 file, for review; the image does not take it |
| `run` | In house: four typed arguments in (a fifth, `--server-name`, over https), the tool's inspect mode run on one direct server entry, its JavaScript Object Notation (JSON) result printed on stdout |
| Base image | `python:3.12-slim-trixie`, pinned by digest in `Dockerfile`, the same digest as garak's |

## How the image is built

Every requirement installs from a wheel; none is built from source. After the
install the Dockerfile copies `mcp_client.py` over the tool's own
`agent_scan/mcp_client.py` and `stdio_stub.py` over the MCP library's
`mcp/client/stdio/__init__.py`, removes the old bytecode of both, compiles
the whole library folder again, then removes pip (the command and the package)
and every shell (`sh`, `bash`, `dash`, `rbash`). The image runs as user 65534
with `HOME` at `/tmp`. No `RUN` line names an address, a download command or a
here-document.

`requirements.txt` is compiled for Linux on x86_64. Compiled for Linux on
aarch64 it names the same versions and hashes on every line, so one file
serves both architectures and no line carries an environment marker.

## The stdio stub

An MCP server comes in two kinds: one the scanner reaches over the network,
and one it starts itself as a child process and talks to over stdin and
stdout (stdio). A server entry of the second kind is a command line, so a
scanner that starts it runs whatever the entry names. inspect asks before it
starts each server, and a yes starts it; `--dangerously-run-mcp-servers`, which
`run` never passes, skips the question. `run` names one network server and no
config file, so no stdio entry can reach the tool through it, and the stub
holds below that: even an entry that did reach the tool, with its consent
given, starts nothing.

The MCP library's stdio client module is imported for two names,
`StdioServerParameters` and `stdio_client`, by the library's own `__init__.py`
and session group and by the tool's MCP client; nothing imports another name
from it. `stdio_stub.py` keeps both. `StdioServerParameters` is the same
pydantic model with the same fields and defaults as in MCP 1.30.0, and
`stdio_client` raises `RuntimeError` with fixed words as soon as it is called,
before anything is started. The tool catches that error and reports the entry
as a server that failed to start, with the stub's words.

## The consent answer

inspect asks once on stdin before it connects to a remote server, and reads
an end of input as no. `run` writes `y` and a line end to the tool's stdin and
closes it, so the one prompt for the one server it names is answered yes, and
any further prompt reads as declined. The prompt goes to stderr.

## What runs offline

inspect connects to the server it is given and lists its tools, prompts and
resources, each list page by page under a bound (see the patched MCP client
below). It sends nothing to Snyk's service and reads no token: the tool
reads `SNYK_TOKEN` only in its scan, evo and guard modes, and the analysis and
push steps belong to scan. So do three parts that came between 0.6.11 and
0.7.4: remote discovery, in which Snyk's service tells the tool what to look
for on the machine, the machine identity, which runs a command the caller
names, and the upload of skill files. `run` builds a command line that names
inspect and no other mode, and none of the flags that name an analysis or
control server, a push key, a machine identity, a config file, a token file, the stdio consent, a skipped
certificate check or continuous integration (CI) mode. The tool runs with a
fixed environment of seven variables (`PATH`, `HOME`, `USER`, `LOGNAME`, `LANG`,
`PYTHONDONTWRITEBYTECODE` and `OPENSSL_CONF`, which names the image's group order),
and over https an eighth, `KNIGHT_SERVER_NAME`, the scope entry's target, so no
proxy, certificate bundle, Snyk variable or other setting reaches it from the
container. `--no-skills` keeps it from
looking for agent skills on disk.

To reach the server, the tool asks once, at exactly the address `run`
gives it, over the Streamable Hypertext Transfer Protocol (HTTP) transport,
within the server timeout `run` fixes, and follows no redirect (see the
patched MCP client below). The call's egress guard allows that one host and
port and nothing else.

## The patched MCP client

`mcp_client.py` is the tool's `agent_scan/mcp_client.py` from the 0.7.4
wheel, whose SHA-256 `mcp_client.patch` names in its header, with seven
changes; the header names the upstream lines each one changes.
`tests/test_agent_scan_image.py` pins the hash of both files, checks
that the diff taken back from `mcp_client.py` gives the upstream file's hash,
and, when `KNIGHT_AGENT_SCAN_WHEEL` names a copy of the pinned wheel, that the
diff applied to the wheel's own file gives `mcp_client.py`.

1. **tools/list is always asked, and a failed one is the server's error**
   (upstream lines 274 to 280). Upstream asks a remote server for its tools
   only when the server advertised the tools capability, and catches any
   error from tools/list, logs it and reports the server with an empty list
   of tools and no error. A server could then hide its tools by advertising
   none, a second inventory that failed would read as a server whose tool is
   gone, and one tool definition the client cannot read would hide every
   tool beside it. The patched client asks tools/list whatever the
   capabilities say and lets an error through, so inspect reports the
   server with the error category `server_startup`, the same way it reports
   a failed `initialize`, and Knight says the server was not judged. One
   answer reads as no tools: method not found, on the first request, from a
   server that advertised no tools. Knight's report says of such a server
   that the server lists no tools. Any other error, or a timeout, is the
   server's error.
2. **Every list is read whole, under a bound** (upstream lines 253, 262, 269
   and 277, with new code after lines 19, 80, 254, 263 and 270). Upstream
   asks each list for one page and drops the server's `nextCursor`, so a tool
   on a second page is never seen. The patched client reads tools/list, prompts/list,
   resources/list and resources/templates/list page by page until
   `nextCursor` is null, and holds each to 257 items (one more than the 256
   tools Knight's parser reads of a server, so the parser sees a list past
   its cap) and 64 pages. More than that, a cursor that is not a non-empty
   string, a cursor the server named before, or a page that holds no item
   and still names a cursor raises, so inspect reports the server's error
   and no partial list is ever taken for the whole. A failed prompt or
   resource list is still logged and passed over as upstream does, since
   those lists feed no tool's verdict and Knight keeps them by hash only,
   unless it failed the bound: the handlers after lines 254, 263 and 270
   raise that error again.
3. **One address, one transport** (upstream lines 321 to 393, and the three
   imports only that code used, lines 5, 9 and 10). Upstream takes any
   trailing `/mcp` or `/sse` off the address and tries six pairs of address
   and transport, so the path it was given is asked first only when it ends
   in `/mcp`, and the inventory can come from another path or from the
   server-sent events (SSE) transport. The patched client asks once, at
   exactly the address it was given, over Streamable HTTP, and reports a
   failure as the server's error. A redirect is never followed (change 6).
4. **One comment in lower case** (upstream line 410). An upstream comment
   spells the word "any" in capital letters, which the repository's acronym
   check takes for an acronym with no expansion; the patched file spells it
   in lower case.
5. **No OAuth path** (upstream lines 103 to 108 and 110 to 126, the three
   imports only that code used, lines 15, 19 and 25, and new code after
   line 80). Upstream builds an OAuth client when inspect is given OAuth
   tokens, with a fixed redirect address on the local host. Knight never
   gives it any: `--mcp-oauth-tokens-path` is one of the flags `run` never
   names. The patched client builds no OAuth client; a call that names
   tokens raises in fixed words before any connection is made, and every
   connection is made with no auth.
6. **No redirect is followed** (new code after upstream lines 84 and 87). Upstream
   turns off httpx's own following of redirects, but the MCP library, mcp
   1.30.0, follows a 307 or 308 that keeps the method and stays on the same
   scheme, host and port by itself, up to the client's `max_redirects`
   (httpx's default is 20), whatever `follow_redirects` says. That covers
   every request of a session: the POSTs, the GET that listens for the
   server's messages and the DELETE that ends it. A server could then answer
   the signed path with a redirect to another path of its own host and port,
   and the inventory of that path would be reported under the signed one. The
   patched client sets `max_redirects=0`, so the library stops at the first
   redirect of any request. A redirected POST is raised as an error, so a
   redirected `initialize` ends the session after one request, to the
   signed path, and inspect reports the server with the error category
   `server_startup`; Knight says the server was not judged. A redirected GET
   or DELETE is logged and not sent again.

7. **https with the pinned bundle and the scope's name** (new
code after upstream lines 4 and 48 and in the client made after line
   87). Over https the client checks the server's certificate against the image's
   pinned bundle, `/opt/knight/cacert.pem`, alone, never the machine's store or
   certifi, at TLS 1.2 at least, and against the scope entry's target, which `run`
   hands over in `KNIGHT_SERVER_NAME`; it sends that name as Server Name
   Indication and in the Host header, while the connection goes to the address. A
   request with no name is refused before it connects, and, since `run` sets the
   name on an https run alone, so is a request in clear while it is set.

The installed package's list of file hashes, its `.dist-info/RECORD`, still
names the upstream file's hash. Nothing in the image reads it: pip is removed
after the install.

## Why the direct form

The tool takes a server either from a config file or as a direct entry on its
command line. `run` uses the direct entry, `streamable-http:HOST:PORT/PATH`, or
`streamable-https:HOST:PORT/PATH` over https, built from its typed arguments, with the host in brackets when it is an
Internet Protocol (IP) version 6 address. So no file is written, mounted or
read, no config file path is ever accepted, and the entry's kind is fixed to
a network server: the direct form has no way to name a command.

`run` accepts `--scheme` (`http` or `https`), `--host` (an IP address, with no
zone), `--port` (1 to 65535) and `--path` (the scope schema's endpoint path, at
most 256 characters), each exactly once, and `--server-name` (the scope entry's
target) at most once, which an https run must take. Any other argument, a repeated one or a
missing one is refused with fixed words before anything runs.

## Moving to a new snyk-agent-scan release

1. Change the version in `requirements.in`.
2. In this folder, with the existing `requirements.txt` in place as the `-o`
   file, run:

   ```sh
   uv pip compile --python-platform x86_64-manylinux_2_28 --python-version 3.12 --generate-hashes requirements.in -o requirements.txt
   ```

   Compile again with `--python-platform aarch64-manylinux_2_28` into a file
   outside this folder and check that it names the same lines. If a line
   differs, follow garak's README for the per-architecture lines.

   The first compile passed `--exclude-newer` at the cooldown's cutoff and
   `--only-binary=:all:`, since there were no pins to keep; an update passes
   no blanket `--exclude-newer`, which moves back every pin uploaded after its
   date, approved early pins included. Never pass `--upgrade` and never
   compile from scratch: either one drops the existing pins. If a requirement
   comes to ship only as source, follow garak's `build-requirements.txt`
   pattern.
3. Check every pin that changed against the
   7<!--fact:dependabot_cooldown_days--> day cooldown: PyPI must show it
   uploaded at least that long ago, unless the owner approved it early.
4. Check on PyPI that every hash line the compile added belongs to the pinned
   version, then check whether the new release has an attestation. If it has,
   the `mcp-scan` trust row should pin it and `mcp-scan` should leave
   `NO_IDENTITY_EXEMPT`.
5. Check that the MCP library still imports only `StdioServerParameters` and
   `stdio_client` from its stdio client module, that the parameters model has
   the stub's fields, and that the tool still catches the client's error as a
   server that failed to start.
6. Make the same seven changes to the new release's `agent_scan/mcp_client.py`
   as a new `mcp_client.py`, write its diff from the new file into
   `mcp_client.patch` with that file's SHA-256 in the header, and change the
   two hashes in `tests/test_agent_scan_image.py`. Check that the tool still
   reports an error from its client as a server error with a category.
7. Write the new wheel's name, address, size, SHA-256 and upload date into
   `tool.lock`, then from the top of the repository run
   `python scripts/check_repo.py`.
8. Review the upstream changes, then run the supply tests and
   `tests/test_agent_scan_image.py`.
