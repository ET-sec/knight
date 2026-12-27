# crawler

Knight's web crawler image, built locally by `knight tools build` or the
first time a `web/scrapling` call runs, after the gate allows that call and
before any approval is spent. It is tagged `knight-crawler:<first 16 hexadecimal characters>`
of a hash over every file in this folder, and the full hash goes in the image
label `knight.src`, which Knight checks before it reuses a local image. Knight
refuses to build this folder while it holds `__pycache__`, `.dockerignore` or a
symbolic link, so delete cached bytecode first.

After the install the Dockerfile removes pip (the command and the package),
ensurepip with the pip wheel it bundles, and every shell (`sh`, `bash`, `dash`,
`rbash`), reading the library paths from Python's sysconfig. The build fails if
Python can still find pip or ensurepip, a pip command is left in /usr/local/bin,
or a pip wheel or a pip dist-info folder is left anywhere in the image. `scrapling[fetchers]` brings the
playwright and patchright Python packages. The crawl starts no browser, so the
build removes the Node.js driver of each, and no browser binaries are installed.

| Part | Origin |
|------|--------|
| Scrapling (fetcher and spider) | Third party: [D4Vinci/Scrapling](https://github.com/D4Vinci/Scrapling), BSD-3-Clause, version and hashes pinned in `requirements.txt` |
| `crawl.py` | In house: the same-host crawl, the JSON Lines output and the limits |
| Base image | `python:3.15-slim-trixie`, pinned by digest in `Dockerfile` |

A crawl that reaches nothing fails. The crawl reached its target when at
least one seed (`/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`
and `/`) got an HTTP status other than 429, 502, 503 or 504, a 404 or a 500 included, so a site with
one page and no links is reached and the crawl exits 0. A seed that is pushed back with one of those four,
fails to connect, is reset or times out before a status line counts for
nothing. The seeds go out one at a time in that order, the discovery
files first, so the links robots.txt and sitemap.xml name are queued before
the home page's links can fill the request budget. Three timeouts in a row
stop the crawl only once every seed has been sent, so a site that stalls on
its discovery files is still asked for `/`, at the cost of one more request
timeout, 20 seconds at most. Only the crawl's own deadline can stop it
before every seed is sent. A home page pushed back that way is not reached either when no page beside the seeds
was recorded, whatever the discovery files answered. When the crawl did not reach its target,
`crawl.py` prints its summary with `"reached": false` and exits 4. Knight records a failed call whose reason
reads `tool exited with 4`. That reason does not say what the exit means
in words yet, so [docs/tools/web.md](../../docs/tools/web.md#scrapling) says it.

To move to a new Scrapling release:

1. Change the version in `requirements.in`.
2. In this folder, with the existing `requirements.txt` in place as the `-o`
   file, run the command that wrote it, so uv keeps every pin it can:

   ```sh
   uv pip compile --universal --python-version 3.12 --generate-hashes requirements.in -o requirements.txt
   ```

   Never pass `--upgrade` and never compile from scratch: either one drops the
   existing pins, so packages the release does not touch can move too.
3. Check every pin that changed against the
   7<!--fact:dependabot_cooldown_days--> day cooldown: the Python Package
   Index must show it uploaded at least that long ago, unless the owner
   approved it early. Never pass a blanket `--exclude-newer`, which moves
   back every pin uploaded after its date, approved early pins included.
   When a cutoff is needed, pass `--exclude-newer-package <name>=<date>`
   only for a pin the owner approved early, dated after its upload.
4. Check on the Python Package Index that every hash line the compile added
   belongs to the pinned version.
5. From the top of the repository, run `python scripts/facts.py --write`,
   update by hand the `scrapling[fetchers]` version quoted in the Image step
   of [Attaching a tool](../../docs/maintenance.md#attaching-a-tool), which
   facts.py checks but does not rewrite, and run
   `python scripts/check_repo.py`.
6. Review the upstream changes, then run the crawler tests and the live lab
   test.
