# crawler

Knight's web crawler image, built locally by `knight tools build` or the
first time a `web/scrapling` call runs, after the gate allows that call and
before any approval is spent. It is tagged `knight-crawler:<first 16 hexadecimal characters>`
of a hash over every file in this folder, and the full hash goes in the image
label `knight.src`, which Knight checks before it reuses a local image. Knight
refuses to build this folder while it holds `__pycache__`, `.dockerignore` or a
symbolic link, so delete cached bytecode first.

After the install the Dockerfile removes pip (the command and the package) and
every shell (`sh`, `bash`, `dash`, `rbash`). `scrapling[fetchers]` brings the
playwright and patchright Python packages and their Node.js drivers, but no
browser binaries are installed.

| Part | Origin |
|------|--------|
| Scrapling (fetcher and spider) | Third party: [D4Vinci/Scrapling](https://github.com/D4Vinci/Scrapling), BSD-3-Clause, version and hashes pinned in `requirements.txt` |
| `crawl.py` | In house: the same-host crawl, the JSON Lines output and the limits |
| Base image | `python:3.12-slim-trixie`, pinned by digest in `Dockerfile` |

To move to a new Scrapling release: change the version in `requirements.in`,
run `uv pip compile --universal --python-version 3.12 --generate-hashes
requirements.in -o requirements.txt`, review the upstream changes, then run
the crawler tests and the live lab test.
