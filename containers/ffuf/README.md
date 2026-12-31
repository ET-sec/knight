# ffuf

The image of the web lane's `ffuf` tool. It guesses names on one site the gate approved, at one address and one port: folders and files below a folder (`profiles/web/ffuf.dir.yaml`), or the names of query parameters on one page (`profiles/web/ffuf.params.yaml`). ffuf does the guessing, behind a proxy of Knight's that makes every request itself, and Knight's wrapper decides which answers count. Both profiles are exploit class and carry `data_change`, since a guessed page can be one that changes or deletes something when it is asked for, so each call runs under a signed approval of its own.

## What it holds

| File | Version | Upstream | License |
|------|---------|----------|---------|
| ffuf (Fuzz Faster U Fool), built from source at the commit tagged v2.3.0 (`256c1b02499f5f8672af965d4ad7a321d606bc65`) for x86_64 or aarch64 | 2.3.0, published 2026-09-09 | https://github.com/ffuf/ffuf | MIT |
| `guess.py`, Knight's wrapper, proxy and the image's entry point | Knight's own | this repository | Apache-2.0 |
| `lists/common.txt`, `lists/pages.txt`, `lists/parameters.txt`, short word lists | Knight's own | this repository | Apache-2.0 |
| `cacert.pem`, the certificate authorities an https target is checked against | the copy `config/authorization/cacert.pem` holds | https://curl.se/docs/caextract.html | MPL-2.0 |

The first stage builds ffuf with Go on `golang:1.27.5-alpine3.24`, naabu's Go builder by the same digest; the image Knight runs builds from `python:3.15-slim-trixie`. Both are pinned by the digest of their multi-platform index. The binary is built with `CGO_ENABLED=0`, so it is static on both architectures. The image Knight runs has pip, ensurepip and every shell removed, and runs as user 65534.

ffuf built from its module calls itself `v2.1.0-dev`: the 2.3.0 source still holds that word, and only the maker's own release build writes another. That name stays in the container: no part of Knight asks the program for its version, and the one Knight states is the one the build pins. The proxy writes `User-Agent: knight-ffuf (authorized security test)` on every request, as each client of Knight's does, so a site's owner sees one name and whom to ask.

## How it is held

The maker signs the checksum file of its release binaries with an OpenPGP key. Those binaries carry the release's own old module pins, so Knight does not use them. It builds ffuf from source as it builds naabu and the cache scanner, and `config/supply/trust.yaml` gives `ffuf` their row, kind `gosumdb`:

- `go.mod` names ffuf as a tool at v2.3.0, and raises these modules past the release's own pins, which are old:
  - `github.com/andybalholm/brotli` from v1.0.5 to v1.2.7
  - `golang.org/x/net` from v0.7.0 to v0.64.0
  - `golang.org/x/sys` from v0.5.0 to v0.50.0
- `go.sum` pins every module by hash, and `tool.lock` holds ffuf's own module line from it.
- `Dockerfile` runs `go mod download`, the one step that reaches the network, from the Go module proxy alone. The step after it holds `go.sum` unchanged and runs `go mod verify`, and every later step runs with `--network=none`. `supply.pin_problems` holds the folder to that shape.
- A build step stops unless the release's own `go.mod` still pins each raised module at the older version the list above gives, so an ffuf bump whose release raised them itself is read again and the raise is dropped.
- The build checks `cacert.pem` against its SHA-256, and `guess.py` checks a word list against the SHA-256 in its table before it uses it.

## The wrapper

`guess.py` takes a fixed set of flags from the profile, each once, and refuses anything else, and any value off its form, in one fixed line that quotes no value. Its head names each flag. No value a caller gives becomes a flag of ffuf's: the command line is built from checked values alone, and `tests/test_ffuf.py` holds it to the letter.

### How many requests

Words, extensions and folders multiply. Before the first request the wrapper works out the most requests the call can send, `requests_at_most`: every word with every extension, in the first folder and, with a recursion, in at most 20 folders below it, a tenth more for requests asked again, and the wrapper's own questions. A call that could pass its `max_requests` is refused and sends nothing. The proxy then holds the same number while the call runs, and the document gives it beside `requests_sent`.

### Calibration

A site that answers every name alike would give every word as a find. ffuf can calibrate itself, but goes on without it when that fails, so the wrapper does it:

1. Before ffuf runs it asks for three names no server has. When one gets no answer, or the three answers share neither a size, a count of words or lines nor a redirect, or a gateway answers them in the target's place, ffuf never runs and the call ends with a line that begins `not calibrated`.
2. While ffuf runs, and once after it, it asks for one more such name every 50 requests, and for the call's own folder or page again, which it asked for once before ffuf ran. When either is answered in another way than before, the site has changed its answers, for one because it now blocks the caller. ffuf is stopped, and every word asked since the last good check counts as not asked. A site that blocks by answering 404 to everything is seen by its folder or page alone. When that was answered as nonsense is from the start, the wrapper asks again for the first two names that were answered in another way, and the site counts as changed when neither still is. A server can refuse a name such as `.git`, or send it elsewhere, by a rule of its own that outlasts a block, so a page that opens takes the place of either. The words answered before one opened are counted under `unwatched`, since such a block may not have been seen among them.
3. After ffuf it asks for three such names of each form a find has, in each folder a find is in: a leading dot, an ending such as `.php`, a closing slash. A find that is answered as they are is left out and counted under `alike`. The wrapper does this for at most 60 pairs of folder and form, and counts the finds of the others under `unjudged`.

ffuf calibrates as well (`-ac`, with three more such words). Its own filter looks at size, words or lines and not at the status, so a real page that has exactly the size of the site's "not found" page can be missed.

### The run

One command, with no shell, nothing on standard input, three fixed environment names and an empty home folder made for the call, so no settings file (`ffufrc`) reaches ffuf:

    /usr/local/bin/ffuf -u http://<target>:<port><folder>FUZZ -x http://127.0.0.1:<proxy port> -w <the checked words> -X <method> -t 1 -rate <rate> -timeout <n> -maxtime <n> -noninteractive -s -se -sf -of json -o <file> -mc <statuses> -mmode <mode> -fmode <mode> ... -ac -acc <word> -acc <word> -acc <word>

then, as the call names them, `-fc`, `-ms`, `-fs`, `-mw`, `-fw`, `-ml`, `-fl`, `-e`, `-D`, `-recursion` with its depth and strategy, `-maxtime-job` and `-ignore-body`. The profiles list every other flag that would follow a redirect, read or run something of the caller's, or write elsewhere under `forbidden_flags`.

### The proxy

ffuf checks no certificate and has no switch to make it (`InsecureSkipVerify` in its `pkg/runner/simple.go`). So it is always given an `http` address and the wrapper's proxy on the loopback address, for an https target too, and sends plain requests that name the target in full. The proxy

- takes one request a connection: GET or HEAD as the call says, no body, exactly the target's name and port in the request line and in one `Host` line, and a path one of the words makes in a folder this call has reached. Any other request, a `CONNECT` too, ends the call with its reason, and the target hears nothing of it;
- writes the request anew to the approved address, with the path byte for byte as ffuf sent it. A word such as `{id}` goes out as `%7Bid%7D`, or as it stands when the call sets `raw`, which adds ffuf's `-raw` (`dir` only: with it ffuf writes a query twice). For https it makes the connection itself, with the target's name in the handshake, and checks the certificate chain and the name against `cacert.pem` alone. A certificate that does not check ends the call before any request is sent, so a site with a certificate of its owner's own authority cannot be tested over https;
- gives ffuf a redirect of the target's own origin in the http form ffuf was given, so that a recursion sees the folder. The document has the address the server wrote. A redirect to any other place is text in the document and is never followed;
- keeps every request, the wrapper's own too, to the scope's rate, one at a time, and holds the number of requests, the size of an answer (5 MiB) and its time.

ffuf sits in the same container as the proxy, and Knight's egress guard lets that container reach the one approved address. So the proxy holds a mistaken ffuf. It does not hold a hostile one, which could open a connection of its own past the rate and the count. The guard holds both to the one address and port.

### What it prints

One JSON object of the format `knight-ffuf/1`, read by `parse.ffuf_guess_v1`. ffuf's result file, read up to 8 MiB, only says which words matched, and each must be one the proxy passed on. Every status, size and time is the proxy's own measure.

A call can end early: at its time, at its number of requests, past 20 folders, when the site stops answering or changes its answers. It never looks finished then. For each folder the wrapper compares the words answered with the words given; `cut` is the number missing and `why` the reason: `time`, `job_time`, `requests`, `folders`, `changed`, `forbidden`, `errors`, `unanswered` or `unasked`. A document with `cut` 0 and an empty `why` is a finished run.

The wrapper exits 0 with the document. Anything else prints nothing on standard output, one fixed line on standard error, and exits 2.

## The time it may take

The call's `seconds` ends ffuf, at most 2700. The whole call, the questions before and after ffuf included, ends 3600 seconds after its start, and the profiles' `timeout_seconds` is 3660. At 10 requests a second the short list `common` takes under a minute.

## Adding a word list

Put the file in `lists/`, name it in the `COPY` line of the `Dockerfile`, and add a row to `LISTS` in `guess.py` with its SHA-256, what it guesses, and whether its words hold `%EXT%`; then add its name to the `list` input of the profile. A line that is no plain name (a space, a `%`, a `?`, a `#`, a backslash, a step up) is left out and counted under `unusable`, so a list made elsewhere can be used as it is. A list may be 1 MiB, and `max_requests` may be 50000.

## Not yet

- `tests/test_ffuf.py` tests the wrapper against a stand-in for ffuf and a stand-in server on the loopback address. The built image is run by one test, `tests/live/test_ffuf_live.py`, against the lab's Juice Shop over http, so no call has met an https site.
- The parser's fixtures are written by hand in the wrapper's form. No recorded run of the image is kept.
- Conditions such as "smaller than" or a range of sizes are not offered: each size, count and time is one whole number.
- Knight speaks HTTP/1.1 to the target. ffuf's `-http2` is not offered: ffuf speaks only to the proxy, so the switch would change nothing the target gets.

## Bumping a version

For a release at least 7 days old, inside the builder image named on the first `FROM` line of the `Dockerfile`, in this folder, run `go get -tool github.com/ffuf/ffuf/v2@<tag>`, `go get <module>@<version>` for each module raised above that the new release still pins at an older version, and then `go mod tidy`, and commit `go.mod` and `go.sum`. Then edit `tool.lock`: the module's `version` and `h1` hash as the new `go.sum` line has them, the tool's `version` and the `released` date. Read the build step that checks the release's own pins again. Check that the notices in `ENDS` and `SKIPPED` still stand in the source, that `USER_AGENT` still matches, that a redirect still opens a folder in the way `Proxy` marks it, and that no new flag needs a place in `forbidden_flags`. Then run `scripts/check_repo.py` and `tests/test_ffuf.py`.
