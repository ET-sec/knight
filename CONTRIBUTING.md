# Contributing to Knight

Thank you for helping. Knight is a security tool that strangers will run against real systems, so every change is held to the rules below.

## Before you start

- Read [docs/README.md](docs/README.md) for the reading order, and [docs/how-knight-decides.md](docs/how-knight-decides.md) for which choices are code, formula, model or person.
- For anything larger than a typo, open an issue first so the design can be agreed before you write code.
- Report security problems in Knight privately, as described in [SECURITY.md](SECURITY.md). Never in a public issue.

## Ground rules for changes

1. **No override.** Pull requests that add a way to skip the policy gate, the scope, the approval or the kill switch are closed ([decision 0008](docs/decisions/0008-no-master-override.md)).
2. **Every gate rule has a test**, including a test that checks its refusal reason. CI fails if any line of the gate is not covered by a test.
3. **Tools are defined only in the catalog.** To add or swap a tool, follow [docs/maintenance.md](docs/maintenance.md), "Swapping or adding a tool". A new tool starts as `status: proposed`, which the gate refuses. `current` means the gate may allow a tool; `knight run` also needs a profile file for it in each of its lanes. Today 42<!--fact:tool_profiles--> profile files exist, for nmap, naabu, the Scrapling fetch crawl, the ZAP baseline, active and api scans, the replay request, active, send and race, the Playwright browse job, the garak fixed-probes scan and harmful-content run, the canary-plant plant and remove, the mcp-scan inspect scan, the mcp-fuzz definitions, authorization, protocol, audience and origin runs, the mcp-call call and call_token, the PyRIT red_teaming, crescendo, pair and suggest attacks, the crtsh, rdap, mail_posture, censys and shodan lookups, the agent-probe fingerprint, the confirm bearer attempt, which the gate refuses while the confirm tool is proposed and the run loop refuses before the gate while its profile names no credential delivery, the smugglex scan, the Web Cache Vulnerability Scanner scan, the proposed signin account, swap, seed and upgrade, and the proposed api-map static and browser. The five<!--fact:catalog_grandfathered--> current tools with none carry a `grandfathered` milestone in the catalog, and `knight run` refuses them until that milestone builds their lane.
4. **Out of scope on purpose:** persistence without a logged cleanup, automated social engineering or profiling of named people, anything that disables or floods the defender's telemetry, denial of service, and attacks on cloud provider infrastructure. See [docs/roadmap.md](docs/roadmap.md).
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

`scripts/check_repo.py` holds every function in `src/knight` over 150 lines to its row in `scripts/long-functions.txt`, at most 10 lines over it, and fails on an unlisted one or a stale row; `python scripts/check_repo.py --record-long-functions` re-records that file only when changes are merged, never inside a feature's own pull request, and prints each function it adds and each number it raises.

The repo checks read only the files git tracks, so a build copy or an editor's leftovers are never checked. `git add` a new doc or diagram source before you run `scripts/check_repo.py` or `scripts/check_repo.py --record-renders`; until then neither sees it. Every tracked YAML file writes each key once in its mapping, since a YAML library keeps the last of two and says nothing.

Pull requests need nine<!--fact:required_checks--> green continuous integration (CI) checks (policy, repo-checks, secrets, workflow-audit, lab, lab-2, lab-3, lab-4, lab-5) and are merged by rebase so `main` stays linear. The unit tests run in five shard jobs that the policy job needs; the shards are not required checks of their own, because the policy job runs whatever they ended in. On the daily and by-hand runs it fails unless each one passed; on a pull request each shard skips until the debut and the policy job fails unless every shard was skipped, so the unit tests of a pull request run only on the contributor's machine ([LIMITATIONS.md](LIMITATIONS.md#known-gaps)). Run the full unit test suite before every push. A pull request from a fork never passes the `lab` check, and that is on purpose: one of the job's steps follows the quickstart guide, and `knight tools install --accept-lock` refuses to run for a fork's change (`src/knight/ci.py` `event_refusal`). A maintainer reads such a change and opens it again from a branch of this repository, with its commits as they are. Every job in `.github/workflows/ci.yml` is either a required check or a job the policy job needs. Add a new test module to the list of exactly one shard in that file; `scripts/check_repo.py` fails on a module in no shard or in two. Each shard publishes the count of tests that passed, and the policy job fails when the shards passed fewer between them than the floor in `scripts/ci-floor.toml`. An xfail test is never counted, one that passes fails under `xfail_strict`, and `scripts/check_repo.py` refuses a test marked xfail unless `scripts/xfail-allowed.toml` names it with the reason. It also holds `tests/shardcount.py`, the lines of `tests/conftest.py` that wire it in and the pytest table of `pyproject.toml` to the digests in its `FLOOR_HELD`, so a change to any of them changes that record in the same commit; the error prints the new digest. A `conftest.py` belongs in the folder of the tests it serves, never at the root, and no `conftest.py`, module one imports or plugin module may name the counter, write the session's exit status, look a plugin up by a computed name, add a mark by a computed name or call `eval` or `exec`. A pull request that adds tests leaves both floor lines alone; the combined pull request that lands them (the train) sets the floor in its last commit (pipeline rule 60): that commit takes the new total, the sum of the `knight-shard collected` lines in the shard logs, less about 1 percent, changes the floor number in `scripts/ci-floor.toml` and on the floor line of the policy step in `ci.yml`, then runs `python scripts/facts.py --check`. The step `--check` prints on a mismatch is the reference, not text to paste.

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
