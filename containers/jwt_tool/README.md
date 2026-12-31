# jwt_tool

The identity lane's image: jwt_tool 2.3.0, ticarpi's JSON Web Token toolkit (github.com/ticarpi/jwt_tool, GPL-3.0),
built by Knight.

## What it holds

- `/opt/jwt_tool/`: jwt_tool's source at the commit its tag v2.3.0 names, 3bc7407cf2222d6a821dcc19c776e5a1b1cb9a9b,
  unpacked from the archive GitHub makes of that commit, with its wordlists beside it. The `offline` profile reads one
  of them, `jwt-common.txt` (129 words, under jwt_tool's own GPL-3.0), and no other: the build and each run hold it to
  its SHA-256, 3f41b54f032bddccbb60d04c5a80d8ece778bb9fbec72afbbfb0c5730f2ee62f, and each run to its count
  too, since every text on `found` names it (`WORDS_COUNT` in the wrapper, `JWT_OFFLINE_WORDS` in `src/knight/parse.py`).
- The Python requirements jwt_tool's code imports: termcolor, pycryptodomex, requests (with urllib3, idna,
  charset-normalizer and certifi) and ratelimit, plus setuptools, which builds ratelimit. jwt_tool's own
  requirements.txt also names cprint, which its code never imports (it takes cprint from termcolor), so the image
  holds none.
- `/opt/knight/jwt.py`: Knight's wrapper (`knight_jwt.py`), the entrypoint of the `live` and `offline` profiles. For
  `live` it imports jwt_tool's functions to forge tokens and sends each request itself; for `offline` it tries the empty
  key and the word list against one token's signature and sends nothing. jwt_tool's own main never runs.
- `/opt/knight/cacert.pem`: the pinned certificate bundle the wrapper checks an https target against.
- No pip, ensurepip or shell: the build removes them and fails if pip or ensurepip is left. The image runs as user
  65534, with `HOME=/tmp`.

Copyleft source: upstream's own, unmodified.

## How it is held

jwt_tool's upstream signs nothing: it publishes no release file and no signature, and its tag names a commit alone.
So its trust row in `config/supply/trust.yaml` is kind none and it installs exempt by name
(`supply.NO_IDENTITY_EXEMPT`), held by its pins alone, as invoke-atomic is:

- `tool.lock` pins every file the build takes by SHA-256: the source archive and one PyPI file for each
  requirement, two for pycryptodomex, one wheel per architecture.
- The `Dockerfile` fetches each by an `ADD --checksum` line whose address and SHA-256 are that artifact
  (`supply._checked_adds`), and its one `RUN` has no network (`supply._sealed_runs`), so nothing else reaches the
  build, and nothing is fetched at run time.
- pip installs from those files alone (`--no-index`), each by the hash `requirements.txt` pins (`--require-hashes`),
  and builds ratelimit, which PyPI ships only as source, with the hash-pinned setuptools that
  `build-requirements.txt` installs first.
- The base is pyrit's Python 3.12 image, pinned by digest.

The versions shared with another image are that image's: certifi, termcolor and setuptools are pyrit's, requests,
urllib3, idna and charset-normalizer garak's (`tests/test_jwt_tool_folder.py`).

GitHub makes a commit's archive when asked and has changed how it makes them before. A changed archive fails the
build's check of its SHA-256, so nothing that fails it is built; the archive is then pinned again.

## Bumping a version

For a tag at least 7 days old: read the commit the tag names on github.com, fetch that commit's archive and take its
SHA-256, and read the new requirements.txt. Pin each requirement the code imports by the file PyPI lists for it, its
address and SHA-256 from PyPI's JSON metadata, in `tool.lock`, `requirements.txt` and the `ADD` lines together, and
check the release for a signature first: jwt_tool leaves the exemption in the commit that pins one it signs in a form
Knight checks. Read what changed in `jwt-common.txt`, and write its new SHA-256 in the `Dockerfile`, in
`knight_jwt.py` (`WORDS_SHA256`) and above. Then run `tests/test_jwt_tool_folder.py`, `scripts/check_repo.py` and the image build.
