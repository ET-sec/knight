# crawler

Knight's web crawler image, built locally by `knight tools build` or the
first time a `web/scrapling` call runs. It is tagged `knight-crawler:<hash>`
from every file in this folder.

| Part | Origin |
|------|--------|
| Scrapling (fetcher and spider) | Third party: [D4Vinci/Scrapling](https://github.com/D4Vinci/Scrapling), BSD-3-Clause, version and hashes pinned in `requirements.txt` |
| `crawl.py` | In house: the same-host crawl, the JSON Lines output and the limits |
| Base image | `python:3.12-slim-trixie`, pinned by digest in `Dockerfile` |

To move to a new Scrapling release: change the version in `requirements.in`,
run `uv pip compile --universal --python-version 3.12 --generate-hashes
requirements.in -o requirements.txt`, review the upstream changes, then run
the crawler tests and the live lab test.
