# zap

Knight's ZAP baseline image, built locally by `knight tools build` or the
first time a `web/zap/baseline` call runs, after the gate allows that call
and before any approval is spent. It is tagged `knight-zap:<first 16
hexadecimal characters>` of a hash over every file in this folder, and the
full hash goes in the image label `knight.src`, which Knight checks before it
reuses a local image.

| Part | Origin |
|------|--------|
| ZAP 2.17.0 | Third party: [zaproxy/zaproxy](https://github.com/zaproxy/zaproxy), Apache-2.0; the base image `ghcr.io/zaproxy/zaproxy:2.17.0`, pinned by the digest of its multi-platform index (linux/amd64 and linux/arm64) |
| `baseline.py` | In house: the entrypoint. It starts ZAP on loopback with a key made for the run, scopes it to one origin, sets the rate limit, runs the spider (never a POST form) and the passive scanner, and prints ZAP's JSON report |
| `harden.py` | In house: run twice at build time in exec form. `strip` keeps two allow lists and removes everything else: eleven<!--fact:zap_addons--> add-on files pinned by SHA-256 (spider, passive scanner and rules, reports and their dependencies) and the programs ZAP needs (java with the JRE's `jspawnhelper` and `jexec`, python3, and Knight's two scripts). Every other program anywhere on the filesystem goes, with the compilers' folders, the pip-installed packages (the AWS command line among them), Firefox and Webswing. `check` fails the build if anything outside either list remains, an add-on file does not match its pin, or an add-on declares an active scan rule. Both lists were checked on linux/arm64 and linux/amd64 |

The allow list is the safety line. ZAP's OpenAPI, SOAP and GraphQL add-ons
register spider parsers that import any API definition a page links to and
call every operation in it, with POST, PUT and DELETE, on any server the
definition names; protected mode does not stop them. None of them is in this
image, and the live test `test_a_hostile_target_gets_only_get_and_head_on_the_approved_port`
in `tests/test_zap.py` proves the image sends only GET and HEAD to the one
approved port of a target built to lure it.

To move to a new ZAP release: change the tag and digest in `Dockerfile`
together (check the index with `docker buildx imagetools inspect`), the jar
name in `baseline.py`, the add-on file names and SHA-256 pins in `harden.py`
(the release ships new versions), review the add-on list against the release, then run
`tests/test_zap.py` with `KNIGHT_LAB_TESTS=1`. When the `pscanrules` add-on
moves, check every row of `catalog/verification.yaml` against the new release
as its header says, and update its dated paragraph, or the row whose rule
changed.
