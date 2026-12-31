# browser-signin

Knight's signed-in browser: headless Chromium driven by Playwright, through
one script, `workflow.py`, that signs in as one test account of the signed
scope, runs a person's typed steps through one flow and writes a record of
what they made the browser send. It is the second image of the catalog's
`playwright` tool (its `extra_builds` entry), beside `containers/browser/`, built locally
and tagged by a hash over every file in this folder.

## Why an image of its own

A client that carries a password must be able to check a certificate against
the pinned trust bundle, so `scripts/check_repo.py` `check_tool_trust` takes a
profile with a credential only from a folder that ships that bundle, checks it
at build and names no switch that ignores a certificate error. `containers/browser/` has
such a switch on purpose, for test hosts whose certificate no public authority
signed, and carries no credential. So the two stay apart, and neither gives
anything up.

This image speaks http alone today: the recording relay ends no Transport
Layer Security (TLS), and `workflow.py` refuses an https origin before
Chromium starts. The bundle is in the image and nothing reads it yet
([LIMITATIONS.md](../../LIMITATIONS.md)).

| File | Origin |
|------|--------|
| `workflow.py` | In house: the sign-in, the steps, the record and the variant that leaves one step out. Its docstring is the full account |
| `browse.py`, `apimap.py` | In house: the parts of `containers/browser/browse.py` and `containers/browser/apimap.py` that `workflow.py` stands on, copied word for word |
| `requirements.txt` | `containers/browser/requirements.txt`, byte for byte: Playwright for Python and what it needs, each pinned by version and hash |
| `cacert.pem` | `config/authorization/cacert.pem`, byte for byte: Mozilla's certificate authorities, held to `trust.PINNED` |
| Base image | The one `containers/browser/Dockerfile` builds from, by the same digest |

## When a step is over, and what the record says of it

A click waits for the answers to what it began as the plain browser's does
(`containers/browser/README.md`), and so does the end of a run. The record's
last key, `pending`, counts the requests still open then: no answer, no failure,
or an answer whose body had not ended. Knight keeps the count in the run record,
prints it beneath the call and names it in section 7 of the report. A run that stopped before its last step
says so step by step, and Knight never tells that call as done.

## What keeps the copies equal

- `tests/test_browser_signin.py` compares each statement of `browse.py` and
  `apimap.py` here with the one of that name in `containers/browser/`, and the context
  options with `containers/browser/browse.py`'s less the certificate switch.
- `scripts/check_repo.py` `check_extra_builds` holds the base image and
  `requirements.txt` to `containers/browser/`'s, and refuses a `tool.lock` here:
  `containers/browser/tool.lock` is the tool's one lock.

So a change to a shared part is made in `containers/browser/` first and copied here, and a
new Playwright release (`containers/browser/README.md`, the last section) moves both
folders in one commit.

## When it is built

Its packages are Playwright's, and it holds no `tool.lock`, so
`knight tools install` does not build it. `knight tools build` and
`knight net images export` do, and only while your newest answer on the
install screen is a yes that covers `containers/browser/tool.lock` and Playwright itself
is installed from `containers/browser/` as it stands. Say no, and it is refused at once,
the image already built with it (`src/knight/images.py`
`second_refusal`).

Before that answer is read, Knight holds this folder to the hash in
`config/supply/second-images.yaml`, and `containers/browser/`'s `Dockerfile`,
`requirements.txt` and `tool.lock` to the hashes beside it.
A person wrote them after reading both folders: the same base image, the same
pinned packages. One byte moved in this folder, this page included, or in one
of those three files refuses the image on every machine and fails
`scripts/check_repo.py` `check_second_images`, until a person has read the
change and writes the new hash, which both name.
