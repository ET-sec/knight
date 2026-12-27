# zap

Knight's ZAP baseline image, built locally by `knight tools build` or the
first time a `web/zap/baseline` call runs, after the gate allows that call
and before any approval is spent. It is tagged `knight-zap:<first 16
hexadecimal characters>` of a hash over every file in this folder, and the
full hash goes in the image label `knight.src`, which Knight checks before it
reuses a local image.

| Part | Origin |
|------|--------|
| ZAP 2.17.1 | Third party: [zaproxy/zaproxy](https://github.com/zaproxy/zaproxy), Apache-2.0; the base image `ghcr.io/zaproxy/zaproxy:2.17.1`, pinned by the digest of its multi-platform index (linux/amd64 and linux/arm64) |
| `baseline.py` | In house: the entrypoint. It sends one `GET /` of its own to the approved address and port, then starts ZAP on loopback with a key made for the run, scopes it to one origin, sets the rate limit, runs the spider (never a POST form) and the passive scanner, and prints ZAP's JSON report, or exits 4 with no report when the scan reached nothing (below) |
| `harden.py` | In house: run twice at build time in exec form, here in its baseline mode (`strip baseline`, `check baseline`). `strip` keeps two allow lists and removes everything else: eleven<!--fact:zap_addons--> add-on files pinned by SHA-256 (spider, passive scanner and rules, reports and their dependencies) and the programs ZAP needs (java with the JRE's `jspawnhelper` and `jexec`, python3, and Knight's two scripts). Every other program anywhere on the filesystem goes, with the compilers' folders, the pip-installed packages (the AWS command line among them), Firefox and Webswing. `check` fails the build if anything outside either list remains, an add-on file does not match its pin, or an add-on declares an active scan rule. In both modes `check` also fails when a kept add-on declares an add-on level dependency on an add-on the image does not keep, or keeps at a version outside the declared range, since ZAP then refuses to load that add-on. `check` reads add-on level dependencies only: a dependency declared by one of an add-on's extensions is not checked, since ZAP then skips that extension and still loads the add-on. In the active image, the payloader extension of `ascanrules` declares `custompayloads`, which neither image keeps, and ZAP leaves that extension unloaded. Both lists were checked on linux/arm64 and linux/amd64 |

The allow list is the safety line. ZAP's OpenAPI, SOAP and GraphQL add-ons
register spider parsers that import any API definition a page links to and
call every operation in it, with POST, PUT and DELETE, on any server the
definition names; protected mode does not stop them. None of them is in this
image, and the live test `test_a_hostile_target_gets_only_get_and_head_on_the_approved_port`
in `tests/test_zap.py` proves the image sends only GET and HEAD to the one
approved port of a target built to lure it.

The active image is built from `../zap-active/`, which holds its own
`Dockerfile` and `active.py` and no `harden.py`: Knight stages this folder's
`harden.py` into the copy it builds from, so one script and one set of pins
strip and check both images: an edit to harden.py moves both tags; an edit to
any other file in this folder moves only knight-zap's. Its active
mode keeps the same add-on files plus the released active scan rules
(`ascanrules`) and `oast-beta-0.26.0.zap`, which `ascanrules` declares as a
dependency, each pinned by SHA-256. `oast` plants callback addresses in
requests, can call an outside server and listens for callbacks, so it is held
inert by the wrapper's checks: `../zap-active/active.py` makes them on every
run, and `../zap-active/README.md` lists them. The baseline mode refuses an
`oast` file, so this image never keeps it. The active mode lets only
`ascanrules` declare active rules. `oast` has moved from the keep-out list to
a set of its own (`ACTIVE_DEPENDENCIES`, with the reason beside it). The
active mode's build check names a file of `oast` that is not the pinned one,
and any add-on on its keep-out list (rules not yet released, the API importers,
fuzzers, scripts and automation). This folder's `tool.lock` locks the base of both images, and
`scripts/check_repo.py` fails when `../zap-active/Dockerfile` builds from any
other.

A scan that reaches nothing fails with exit 4 and prints no report. It
counts as reached only when both of these hold: the target answered
the wrapper's own `GET /`, sent before ZAP starts, with an HTTP status line,
and ZAP's history for the origin holds at least one reply ZAP marks as sent,
history type `TYPE_SPIDER` with a status code from 100 to 599, none of the
phrases in `MADE_UP` and a non-zero timestamp. Any status counts, 404,
500, 301 and 302 included. The wrapper reads the origin's history from its
first entry, at most 500 entries, and judges and counts only those, the
summary's `read`. Every other history entry never fails the scan; it is
counted and named in the one-line summary on standard error by its kind:
`never_sent`, `made_up_after_failure`, `made_up`, `unknown`, or
`oversized` for an entry whose answer alone, with its bodies, is over
`MAX_REPORT`, which is counted and never judged. Up to 20 unknown entries
are named by type and status line, and the rest are counted. Knight records exit 4
as a failed call. The run record and the call's chain entry carry its
reason, `tool exited with 4`, the number alone, so
[LIMITATIONS.md](../../LIMITATIONS.md#known-gaps) says what it means. The
report's section 7 lists the call only as `failure tool_exit; class tool`,
the same words it gives exit 2 and exit 3, so the report alone cannot tell
a target the scan never reached from a scan error. Exit 3 is a scan error. The
last line of standard output is the wrapper's own count of the requests ZAP sent
and of those that got no answer, and of those the target refused, by status ([web.md](../../docs/tools/web.md)). In `baseline.py` the history types and the
`MADE_UP` phrases name the ZAP 2.17.0 file and class each was read from.

To move to a new ZAP release: change the tag and digest in `Dockerfile`
together, and in `../zap-active/Dockerfile` to the same line (check the index with `docker buildx imagetools inspect`), the jar
name in `baseline.py` and `../zap-active/active.py`, the add-on file names and SHA-256 pins in `harden.py`
(the release ships new versions, `ascanrules` among them), review the add-on list against the release,
read the constants of `HistoryReference` again from the new jar, search the
new jar and add-ons for the phrases ZAP makes up for a request it could not
send, read again that its network add-on counts each request under
`stats.network.send` (`SEND_COUNTERS`, in both wrappers), and update `TYPE_TEMPORARY`, `TYPE_SPIDER_TEMPORARY`, `SENT_TYPES` and
`MADE_UP` in `baseline.py` with the file and class each comment names, then
run `tests/test_zap.py` with `KNIGHT_LAB_TESTS=1`; its live test
`test_the_history_types_the_baseline_judges_by_are_the_constants_of_the_jar_the_image_ships`
holds the history types to the jar the image ships. When the `pscanrules` add-on
moves, check every row of `catalog/verification.yaml` against the new release
as its header says, and update its dated paragraph, or the row whose rule
changed.
