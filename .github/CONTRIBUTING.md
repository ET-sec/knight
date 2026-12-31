# Contributing to Knight

Thank you for helping. Knight is a security tool that strangers will run against real systems, so every change is held to the rules below.

## Before you start

- Read [docs/README.md](../docs/README.md) for the reading order, and [docs/how-knight-decides.md](../docs/how-knight-decides.md) for which choices are code, formula, model or person.
- For anything larger than a typo, open an issue first so the design can be agreed before you write code.
- Report security problems in Knight privately, as described in [SECURITY.md](SECURITY.md). Never in a public issue.

## Ground rules for changes

1. **No override.** Pull requests that add a way to skip the policy gate, the scope, the approval or the kill switch are closed ([decision 0008](../docs/decisions/0008-no-master-override.md)).
2. **Every gate rule has a test**, including a test that checks its refusal reason. Continuous integration (CI) fails if any line of the gate is not covered by a test.
3. **Tools are defined only in the catalog.** The catalog, [catalog/tools.yaml](../catalog/tools.yaml), lists every tool. To add or swap one, follow [docs/maintenance.md](../docs/maintenance.md), "Swapping or adding a tool". A new tool starts as `status: proposed`, which the gate refuses. `current` means the gate may allow a tool; `knight run` also needs a profile file for it in each of its lanes, and refuses a current tool the catalog marks `grandfathered` until that milestone builds its lane.
4. **Out of scope on purpose:** persistence without a logged cleanup, automated social engineering or profiling of named people, anything that disables or floods the defender's telemetry, denial of service, and attacks on cloud provider infrastructure. See [docs/roadmap.md](../docs/roadmap.md).
5. **The README claims only what runs.** Documentation describes a capability as present only when its test passes in CI.
6. **No compliance claims.** Never write that Knight makes anyone compliant, certified or approved. The repo checker fails on this.

## Checks

Install the hooks once per clone:

```sh
git config core.hooksPath .githooks
```

Two files the hooks read are gitignored, so `git worktree add` leaves them out of a linked worktree: `.githooks/authors.allow`, the approved commit identities, and `.gitleaks.local.toml`, a maintainer's private gitleaks rules. When the repository's git directory is the `.git` folder of the main checkout, as after a plain `git clone`, a hook in a linked worktree uses the main checkout's copy of each unless the worktree has its own, so the checks run the same in every worktree. A linked worktree of a bare repository, even one kept as `<dir>/.git`, of a submodule or of a repository made with `--separate-git-dir` needs copies of its own, or the hooks run without them. When a `--separate-git-dir` directory is itself named `.git`, the hooks read the copies in the folder that holds it, which is not the main checkout. A hook that cannot look for the files, because a git call fails or `.githooks/lib.sh` defines no `private_file`, blocks the commit or push.

Before you push, run what CI runs:

```sh
opa test policy catalog examples/scope --coverage --threshold 100 > /dev/null && opa test policy catalog examples/scope
opa check --strict policy catalog examples/scope tests/property/gate_batch.rego
PYTHONPATH=src python -m pytest -q
python3 scripts/check_repo.py
python3 scripts/locked_policy.py --since origin/main   # compares the branch with its merge base on origin/main; CI names refs/remotes/origin/main in full, since its checkout fetches every tag and git reads a tag named origin/main first
ruff check .
mypy
semgrep --test --metrics=off scripts/semgrep/ && { found="$(find . -path ./.git -prune -o -iname .semgrepignore -print)" && test -z "$found" || { echo "semgrep: no scan runs while a .semgrepignore file is in the tree, since it takes files out of the scan: $found" >&2; false; }; } && semgrep scan --metrics=off --error --disable-nosem --max-target-bytes=0 --json-output /tmp/semgrep.json --config scripts/semgrep/knight.yml --exclude scripts/semgrep . && python3 scripts/semgrep_clean.py /tmp/semgrep.json
gitleaks git . --redact --no-banner --config .gitleaks.toml
```

The `opa` lines run the Open Policy Agent (OPA) on your path, release 1.23.0<!--fact:opa_version--> as CI installs it. Knight itself runs only the release `knight opa install` keeps in `$KNIGHT_HOME/bin`, checked by its Secure Hash Algorithm 256 (SHA-256) hash and version, and checked again whenever the file changes (`src/knight/opa.py`). The unit tests run that same check on a copy of a release binary: the one `KNIGHT_TEST_OPA` names, alone, when it is set, and otherwise the first they find in `~/.knight/bin` or on your path. A source build, such as Homebrew's, matches no release hash, so set `KNIGHT_TEST_OPA` to a downloaded release or run `knight opa install`. Without one, the tests that run the gate skip, and in CI they fail.

`ruff check .` checks the rules `[tool.ruff.lint]` in `pyproject.toml` names, with the ruff version `requirements-dev.txt` pins, as the `policy` job does.

`mypy` holds the modules `[tool.mypy] files` lists to strict typing. Each security module that `scripts/check_repo.py` `SECURITY_MODULES` names joins that list in the commit that adds it, and the repo check fails while one is left out.

Semgrep checks the Python files in the checkout against Knight's own rules in `scripts/semgrep/knight.yml`, except `tests/`, which its built-in ignore list leaves out, and the planted cases in `scripts/semgrep/`, which the command excludes; a local run also reads any untracked file git does not ignore, so a stray script there can fail it. Each rule has a planted case in `scripts/semgrep/knight.py`; a new rule needs a case it catches and one it leaves alone. A new rule, or a change to what one matches, also needs its entry in `RULE_DIGESTS` in `tests/test_semgrep.py`, the value `rule_digest()` there returns, and a new rule raises the rule count of 9 in that file's tests. No `.semgrepignore` file is kept anywhere in the tree, since one takes files out of the scan while it still passes; the `find` before the scan stops it with the message CI prints, and the command ends there. Install it into an environment of its own with `pip install --require-hashes --only-binary=:all: -r scripts/requirements-semgrep.txt`, and set `KNIGHT_SEMGREP` to its `semgrep` so `tests/test_semgrep.py` runs its scan test instead of skipping it.

`scripts/check_repo.py` holds every function in `src/knight` over 150 lines to its row in `scripts/long-functions.txt`, at most 10 lines over it, and fails on an unlisted one or a stale row; `python scripts/check_repo.py --record-long-functions` writes that file anew and prints each function it adds and each number it raises. A maintainer runs it as a change of its own; a pull request that adds a feature leaves the file alone.

The repo checks read only the files git tracks, so a build copy or an editor's leftovers are never checked. `git add` a new doc or a picture's source before you run `scripts/check_repo.py`; until then it is not seen. Every tracked YAML file writes each key once in its mapping, since a YAML library keeps the last of two and says nothing.

Pull requests need ten<!--fact:required_checks--> green CI checks (policy, repo-checks, secrets, workflow-audit, lab, lab-2, lab-3, lab-4, lab-5, lab-6) and are merged by rebase so `main` stays linear. The unit tests run in five shard jobs that the policy job needs; the shards are not required checks of their own, because the policy job runs whatever they ended in. It fails unless each one passed, on a pull request as on every other run. Run the full unit test suite before every push all the same: the shards need about 40 minutes to say what your machine can say first.

**If you send a pull request from a fork,** expect this:

- The checks that run your code start once the maintainer has read the change and approved the run.
- A pull request from a fork never passes the `lab` check, and that is on purpose: one of the job's steps follows the quickstart guide, and `knight tools install --accept-lock` refuses to run for a fork's change (`src/knight/ci.py` `event_refusal`).
- Once the run is approved, the unit tests run on Ubuntu, Kali, macOS and Windows, there inside Windows Subsystem for Linux 2 (WSL2). The lab jobs run on Ubuntu, Kali and WSL2, and `lab` fails on all three for a fork, for the reason above. Run the full suite first all the same, and say in the pull request on which system.
- Once the change is agreed, the maintainer opens it again from a branch of this repository, with your commits as they are, and merges it from there.

Every job in `.github/workflows/ci.yml` is either a required check or a job the policy job needs. Add a new test module to the list of exactly one shard in that file; `scripts/check_repo.py` fails on a module in no shard or in two. Each shard publishes the count of tests that passed, and the policy job fails when the shards passed fewer between them than the floor in `scripts/ci-floor.toml`. An xfail test is never counted, one that passes fails under `xfail_strict`, and `scripts/check_repo.py` refuses a test marked xfail unless `scripts/xfail-allowed.toml` names it with the reason. It also holds `tests/shardcount.py`, the lines of `tests/conftest.py` that wire it in and the pytest table of `pyproject.toml` to the digests in its `FLOOR_HELD`, so a change to any of them changes that record in the same commit; the error prints the new digest. A `conftest.py` belongs in the folder of the tests it serves, never at the root, and no `conftest.py`, module one imports or plugin module may name the counter, write the session's exit status, look a plugin up by a computed name, add a mark by a computed name or call `eval` or `exec`.

A pull request that adds tests leaves the floor alone. The maintainer raises it when the tests are merged, in a commit that takes the new total, the sum of the `knight-shard collected` lines in the shard logs, less about 1 percent, changes the floor number in `scripts/ci-floor.toml` and on the floor line of the policy step in `ci.yml`, then runs `python scripts/facts.py --check`. The step `--check` prints on a mismatch is the reference, not text to paste.

## Writing style

Plain sentences, spelled-out acronyms on first use in each page, no em dashes, no marketing words. Example data uses documentation address ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), `example.com` and `.test` hostnames. Never put a real company, person or address in an example.

## Developer Certificate of Origin

Every commit from a contributor who is not a maintainer ([GOVERNANCE.md](GOVERNANCE.md)) must be signed off under the [Developer Certificate of Origin 1.1](https://developercertificate.org/). By signing off you state that you wrote the change, or otherwise have the right to submit it under the Apache License 2.0. The sign-off is a contributor's statement to the project, so a maintainer's own commits carry none. Add the sign-off with:

```sh
git commit -s
```

which appends a line like:

```
Signed-off-by: Your Name <your-address@users.noreply.github.com>
```

No automated check enforces the sign-off yet; the maintainer checks it before merge.

## License

Contributions are accepted under the Apache License 2.0, the same license as the project. No contributor license agreement is required beyond the sign-off.
