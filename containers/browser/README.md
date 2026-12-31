# browser

Knight's browser image: headless Chromium driven by Playwright, through a
small script, `browse.py`, that runs a typed step list against one origin.
It is built locally and tagged by a hash over every file in this folder, like
every build folder. Knight refuses to build this folder while it holds
`__pycache__`, `.dockerignore` or a symbolic link, so delete cached bytecode
first.

| Part | Origin |
|------|--------|
| Playwright for Python | Third party: [microsoft/playwright-python](https://github.com/microsoft/playwright-python), Apache-2.0, version and hashes pinned in `requirements.txt` |
| Chromium | Third party: the build Playwright 1.66.1 drives (161.0.8219.4, build 1260), inside the base image |
| `browse.py` | In house: the step list, the origin checks, the caps and the output |
| `apimap.py` | In house: the browser API mapper. It loads `browse.py` beside it for the same walls, with its own proxy rule (every http URL to the recording relay beside the browser, every other scheme to the dead proxy), plants a fixed fake sign-in, answers every API request the app tries with an empty success and prints `api_map_v1`'s browser lines, each page line with its count of https and wss URLs that never left. Profile `api-map/browser` runs it, behind the recording relay |
| Base image | `mcr.microsoft.com/playwright/python:v1.66.1-noble`, Playwright's own image for the same release, pinned by its multi-platform index digest in `Dockerfile` |

## What a job can do

A job is a JSON array of at most 32 steps in the one `--steps` argument, read
and checked whole before the browser starts. A second `--steps` is refused,
and standard input is never read. `knight run` fills the argument from the
call's `steps` input, which a person writes:

- `{"type": "open", "path": "/login"}` loads a path of the approved origin.
- `{"type": "click", "role": "button", "name": "Log in"}` clicks the one
  element with that role and that exact accessible name.
- `{"type": "capture"}` takes a screenshot.

Any other step type, any extra key and any value out of range refuses the
whole job with exit code 2 and one stderr line naming why. There is no
selector, no script, no typing and no file.

The approved origin comes as `--scheme`, `--host`, `--port` and `--address`,
with `--timeout`, the profile's limit in seconds. Chromium resolves the host
name to the address and every other name to nothing, and a request handler
aborts every request, web sockets included, whose scheme, name or port is not
the approved one.

Each job gets a fresh context that keeps nothing: no saved state goes in,
downloads and file choosers are refused, service workers are blocked,
permissions are denied, dialogs are dismissed and a page the site opens itself
is closed. A job opens at most 16 pages and takes at most 8 screenshots, and
its handler lets at most 512 requests through. Each step gets at most 30
seconds, and no step starts once fewer than 30 seconds of the timeout are
left. On a network with Internet Protocol version 6 (IPv6) the browser first
waits for the kernel to finish testing the container's addresses. That takes a
second or two; after about ten seconds the browser starts all the same. An
address that becomes valid while a page loads makes Chromium drop the requests
it is just starting, and the summary's `network_changed` counts them.
After a click the job waits for the answers to the requests the click began,
and at its end for every request still open, until nothing has been open or
begun for half a second, and at most 5 seconds each time. So the record does not
depend on how fast the machine is, but for a request a script sends more than half a
second after everything else went quiet: that one is in the record or not, by chance. A page
that polls, or keeps a stream open, uses up both waits: 5 seconds more for each
click, of up to 32 steps, and always one request still open at the end. The summary's `pending` counts the requests
still open when the job ended: no answer, no failure, or an answer whose body
had not ended, which the capture shows with its status. `knight run` prints the count
beneath the call, and its exit code stays that of a done call.

## Output

- stdout: the HTTP Archive (HAR) of the job with no body text in it, at most
  16 MiB: each request's postData keeps its media type and the SHA-256 and
  UTF-8 length of the body text in the browser's own record (`_sha256` and
  `_size`), the same bytes the compare hashed, never its text or its params,
  and every response body omitted. Before that is written it is checked against the
  browser's own request ledger, which holds each request
  the browser continued by its method, URL and the SHA-256 of its body, and a
  request the HAR does not hold as often refuses the job with exit 4 and the
  reason `request_unrecorded`. A bigger HAR is checked the same way and not
  written, and the job exits 4 with the reason `har_over_max`. A temporary
  folder too full to hold the trace or the HAR exits 4 with the reason
  `tmp_full`, and the summary is still printed.
- A job in which no `open` step's navigation got a response from the target,
  such as a closed port, exits 4 with the reason `target_unreached`. Reached is
  the navigation's own response, never a subresource's, so a 404, a 500 and a
  redirect the target sent are reached. This is the one refusal that still
  writes its HAR, the failed entry stripped as any capture is, so the failed
  call keeps it as evidence. Every other reason wins over it and writes no HAR.
  A listener that never answers holds the job for the step's 30 seconds, 44
  seconds in all.
- The HAR's log holds one key of Knight's own, `_knight`: how many steps the
  job was asked for, how many ran whole, why the next one did not (`timeout`,
  `error` or `deadline`), how many requests were still open at the end, and
  how many the browser itself dropped as its network changed.
  Knight reads it there, since it reads nothing of standard error, and never
  tells a job that stopped halfway as done.
- What the check proves: against a hostile page the browser's own record can
  be made to miss requests the browser sent to the approved origin. The egress
  guard holds every such request to the approved address and port, so a browse
  of a hostile page proves only what it recorded: it cannot show that nothing
  else was sent. Commit B of M3b, the guard's own record checked against the
  capture, closes this and is a gate of M3b's close.
- stderr: one JSON line per screenshot and one for the trace, each holding
  only its SHA-256 and byte length, then one summary line with the steps run,
  why the job stopped early if it did, a count of each kind of refusal and, when
  the HAR could be read, `network_changed`.

The screenshots, the trace and the HAR are written to a temporary folder that
is removed before the script exits. The image needs no mount.

## Chromium's sandbox

`browse.py` launches Chromium with `chromium_sandbox=True`, by name, since
Playwright's default is off, and passes no switch that turns any layer of the
sandbox off; `scripts/check_repo.py` fails any build folder, profile or
script that does. Chromium's sandbox puts each renderer in user, process ID
(PID) and network namespaces of its own under a seccomp filter of its own, so
a page that breaks its renderer still meets that sandbox before the container.
Those namespaces need three system calls Docker's default seccomp profile
allows only with `CAP_SYS_ADMIN`, so the image runs under
`sandbox/seccomp/browser.json`, which adds them with their arguments held to the flags
Chromium uses (`sandbox/seccomp/README.md`), while every capability stays dropped.

## Moving to a new Playwright release

1. Change the version in `requirements.in`, and the base image's tag and
   digest in `Dockerfile` to Playwright's image for the same release, with
   both `linux/amd64` and `linux/arm64` in its index.
2. Rewrite `requirements.txt` with every file hash of each pinned release,
   as this command writes it:

   ```sh
   uv pip compile --universal --python-version 3.12 --generate-hashes requirements.in -o requirements.txt
   ```

3. Check every pin that changed against the
   7<!--fact:dependabot_cooldown_days--> day cooldown.
4. Read the mapper's Chromium switches again. Copy Playwright's own
   `--disable-features` list from `chromiumSwitches.ts` in the new wheel into
   `PLAYWRIGHT_DISABLED` in `apimap.py`, and the HTTPS-First feature names the
   new `chrome-headless-shell` holds, for `linux64` and `linux-arm64`, into
   `HTTPS_FIRST`. `tests/test_api_map_browser.py` holds the release they were
   read from, and fails until they are read again.
