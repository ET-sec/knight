# Knight: instructions for coding agents

This file gives a coding agent the commands, conventions and hard limits of this repository. The files it links hold the full rules.

## What Knight is

Knight is an open source red team agent for authorized security testing. A policy gate written for Open Policy Agent (OPA) checks every proposed tool call against a signed scope, and the harness runs only the calls the gate allows, each tool in a hardened container, with every outcome recorded in a hash-chained audit log. It plans a test, runs the security tools, checks the results again and writes a report with the evidence for each problem. [docs/roadmap.md](docs/roadmap.md) lists what is built.

The ground rules of [CONTRIBUTING.md](.github/CONTRIBUTING.md#ground-rules-for-changes), in short:

1. **No override.** Never add a way to skip the policy gate, the scope, the approval or the kill switch ([decision 0008](docs/decisions/0008-no-master-override.md)).
2. **Every gate rule has a test**, including one that checks its refusal reason. Continuous integration (CI) fails if any line of the gate is not covered by a test.
3. **Tools are defined only in the catalog**, [catalog/tools.yaml](catalog/tools.yaml). Add or swap one only as [docs/maintenance.md](docs/maintenance.md#swapping-or-adding-a-tool) describes; a new tool starts as `status: proposed`, which the gate refuses.
4. **Out of scope on purpose:** persistence without a logged cleanup, automated social engineering or profiling of named people, anything that disables or floods the defender's telemetry, denial of service, and attacks on cloud provider infrastructure.
5. **The README claims only what runs.** A capability is described as present only when its test passes in CI.
6. **No compliance claims.** Never write that Knight makes anyone compliant, certified or approved.

## Setup

You need Python 3.11<!--fact:python_min--> or later, and on your path OPA 1.23.0<!--fact:opa_version--> and gitleaks 8.30.1<!--fact:gitleaks_version-->, the versions CI pins, for the policy checks below. Knight itself never runs an `opa` from your path: it runs only the release `knight opa install` keeps in `$KNIGHT_HOME/bin`, checked by its Secure Hash Algorithm 256 (SHA-256) hash and version (`src/knight/opa.py`). The unit tests check a release binary the same way: the one `KNIGHT_TEST_OPA` names, alone, when it is set, and otherwise the first of `~/.knight/bin` and your path. An agent puts `KNIGHT_TEST_OPA=<a release binary>` on every test command line, so the tests never read `~/.knight`; a build from source, such as Homebrew's, matches no release hash. In a clone of your own, with a virtual environment of its own active, run from the repository root (a worktree skips these lines; see **Worktrees** below):

```sh
pip install --require-hashes -r requirements-dev.txt
git config core.hooksPath .githooks
```

The first line is the install CI uses. It installs Knight's dependencies and pytest, pinned by hash, but not Knight itself, so the tests import the package from `src` through `PYTHONPATH=src`, as CI does. In that environment, `pip install -e .` adds the `knight` command. The workflow audit tool, zizmor, comes from `pip install --require-hashes -r scripts/requirements.txt`.

The hooks:

- `pre-commit` runs gitleaks on the staged change, with the maintainer's private rules when `.gitleaks.local.toml` exists; then `scripts/check_repo.py` through `python3 -I`, which reads no `PYTHONPATH`, so commit with the virtual environment active; then the policy tests when `policy/`, `catalog/` or `examples/scope/` changes.
- `commit-msg` refuses an author, committer or co-author missing from the approved identity list, when one is set up. With or without a list, it also refuses a commit message that uses a dash as punctuation: space hyphen hyphen space, an en dash or an em dash, or a hyphen pair that a wrapped line leaves at the end or start of a line. It reads every line above the exact scissors line git writes for a verbose commit, comment lines included, and none below it. A message that quotes a command holding the spaced hyphen pair, such as git checkout with the pair before a path, is refused by design: name the command in words or leave the pair out.
- `pre-push` scans the changes in every commit a push sends for secrets and personal data, whether it goes from a branch, a detached head, a bare hash or a tag: for each ref, the commits after the one the remote holds there, or, for a new ref, its whole history; a merge's own changes are scanned too, and a merge of three or more branches, which it cannot scan, is blocked. A leak, or a scanner that fails to run, blocks the push.

**Worktrees.** A virtual environment shared across worktrees imports Knight from wherever it was installed, often the main clone. From the worktree root, run the tests and the `knight` command with `PYTHONPATH=src`, as CI does, so the worktree's own code runs. `core.hooksPath` is shared with the main clone, and its relative path finds each worktree's own `.githooks`. Change nothing outside your worktree and a scratch directory of your own: not the main clone, another worktree, a shared virtual environment, git's shared config or another branch. Never install into a shared environment, `pip install -e .` included: its `knight` command is the one the maintainer signs with, and an install from a worktree points it at your branch. A bare `pip` may belong to another environment on your path, since an environment made by uv has no pip of its own. If a package is missing, or your branch changes the requirements, make an environment inside the worktree (`python -m venv .venv`, which `.gitignore` covers) or stop and ask.

**Knight home.** Only the tests get a private Knight home (`tests/conftest.py` `_private_knight_home`). Any other `knight` command uses `~/.knight`, which holds the maintainer's audit chains, approvals and halts, unless `KNIGHT_HOME` names another. Outside pytest, make one scratch directory for the task with `mktemp -d`, note its path, and put the variable on the same line as every `knight` command, for example `KNIGHT_HOME=<scratch> PYTHONPATH=src knight doctor`. An `export` in an earlier command does not carry over to the next one in an agent shell that starts fresh, and a command without the variable uses `~/.knight`. Before the first `knight` command, write `[evidence]` with `custody = "file"` to `<scratch>/knight.toml`: the default passphrase custody refuses a run on an engagement with no key, and the command that makes one prompts for a passphrase, which an agent must never answer. A halt kills every container labelled with its engagement id on the Docker host and on knight-re, whatever the home, and the maintainer's ids are listed only in `~/.knight`, so never use `lab-001`, `lab-inject` or a readable name such as `demo` or `test`. Make one fresh random id for the task, as `tests/livelab.py` `engagement` does, with `python3 -c 'import secrets; print("agent-" + secrets.token_hex(6))'`, note it and reuse it. An end to end run belongs in a live test, which gets its own home, keys and engagement id (`tests/livelab.py` `engagement` and `signed`). All of this holds only on a host with no root-owned anchor. On such a host `knight run` starts no call, a dry run included, and refuses with "no anchor at /etc/knight/anchor.toml"; `knight doctor` shows the missing anchor as a warning, so its summary can read `0 failed` while every run is refused, and `knight scope verify` and `knight gate check` still work. pytest is not held by it: the tests switch the requirement off (`tests/conftest.py`). Installing the anchor is the owner's step, `knight anchor init` in their own terminal ([README](README.md#get-started)); an agent does not install it, and stops and asks the maintainer instead. Once the root-owned anchor is installed (the file `/etc/knight/anchor.toml` exists), it pins the state folder: a `KNIGHT_HOME` other than that folder is refused, and its refusal tells you to set `KNIGHT_HOME` to the pinned folder, which is the maintainer's `~/.knight`; never follow it. `knight halt` takes the pinned folder whatever `KNIGHT_HOME` names, so a scratch home no longer keeps a halt out of `~/.knight`. A scratch home never keeps a knight-net command out of `~/.knight/knight-net/` either: knight-net's generation, its spent, touched and engagement marks and its route lock live there for every Knight home on the machine (`paths.net_shared_dir`), and the tests stand that folder in (`tests/conftest.py` `_private_net_shared_dir`). On such a host an agent runs no `knight` command outside pytest, `knight halt` above all; it stops and asks the maintainer instead.

## Checks before every commit

Run these from the repository root, or from the worktree root. CI runs each of them on every pull request, the facts check inside `check_repo.py` and the unit tests in five shard jobs. Run the unit test line yourself all the same before every push:

```sh
opa test policy catalog examples/scope --coverage --threshold 100 > /dev/null && opa test policy catalog examples/scope
opa eval --fail --format raw -d policy -d catalog -d examples/scope 'x := data.knight.gate_test.example_allows_lab_call; x == true'
KNIGHT_TEST_OPA=<a release binary> PYTHONPATH=src python -m pytest -q -n auto
python scripts/check_repo.py
python scripts/facts.py --check
python scripts/locked_policy.py --since origin/main   # compares the branch with its merge base on origin/main; CI names refs/remotes/origin/main in full, since its checkout fetches every tag and git reads a tag named origin/main first
gitleaks git . --redact --no-banner --config .gitleaks.toml
zizmor --offline --no-config --no-ignores --collect=all --strict-collection .github   # when a workflow changes; CI runs it online
```

The first line fails when any line of the gate is not covered by a test. The second proves that the example scope loads at `data.scope` and allows a lab call once its signature is marked verified.

The unit test line runs on every core, so `-n auto` needs the dev extra installed (`pytest-xdist`), and live tests stay serial because they hold one lab lock.

### Unit tests and live tests

Unit tests reach no model, no Docker daemon and no resolver. [tests/conftest.py](tests/conftest.py) gives every test its own `KNIGHT_HOME`, and its own knight-net shared folder (`_private_net_shared_dir`), and replaces `providers.send`, `audit.sweep`, `audit.stop_containers`, `guard.drop_all` and `doh.https` with functions that fail the test. Its autouse `_test_custody` stands in for evidence key custody: `keystore.configured` gives file custody unless the test home's `knight.toml` names a kind, the passphrase prompt answers `TEST_PASSPHRASE` without a terminal, and `keystore.TMUTIL` is None, so no test reaches Time Machine. A test of the default kind as Knight ships it asks for the `real_configured` fixture. It also points `opa.path` at a checked, owner-only copy of the session's OPA release binary; a test that needs one is marked `needs_opa` from `tests/opabin.py`, which skips without one and fails under CI. Fakes for the container backend and for name lookups are in `tests/fakebackend.py` and `tests/fakedns.py`.

Live tests skip unless their switch is set. A lab test opts in through its file's `live` marker, or a module `pytestmark`, whose reason contains the literal text `KNIGHT_LAB_TESTS=1` (`KNIGHT_RE_TESTS=1` for knight-re, `KNIGHT_NET_TESTS=1` for knight-net), as every existing marker does. `tests/conftest.py` `live_test` reads that text and lifts the daemon guards for that test alone, so a unit test in the same file keeps every guard, even in a live session. The `runsc` and browser tests skip through their own markers and keep every guard.

A new live test runs under an engagement id of its own, from `livelab.engagement()`, and signs any scope it needs with `livelab.signed()`; it never names `lab-001` or `lab-inject`. `tests/test_livelab.py` fails a lab test that names either, but it finds lab tests only by a `live` decorator or a module `pytestmark` that names `KNIGHT_LAB_TESTS`.

| Switch | What the tests reach | Where they run |
|--------|----------------------|----------------|
| `KNIGHT_LAB_TESTS=1` | Docker and the bundled lab | CI's `lab` job, or any machine with Docker; the bundled lab only |
| `KNIGHT_EXPECT_LAB_IPV6=1` | Nothing more than `KNIGHT_LAB_TESTS=1` reaches: it makes `tests/live/test_ipv6_live.py` fail, rather than skip, when the lab network comes up carrying Internet Protocol version 4 (IPv4) only | CI's `lab` job, whose Docker gives the lab's Internet Protocol version 6 (IPv6) half with no host IPv6; elsewhere leave it unset, so a lab without IPv6 skips those tests |
| `KNIGHT_JOUST_TESTS=1` | With `KNIGHT_LAB_TESTS=1`, Falco under the lab's `joust` profile, which watches the host's kernel: it makes the live tests of `tests/live/test_joust_live.py` start Falco and fail, rather than skip, when Falco does not come up | A rootful Linux Docker daemon with AppArmor on, such as CI's `lab` job's, whose live step sets the switch (so does `lab-2`'s, held to the same steps, which lists no Joust module). `lab.up` refuses the `joust` profile on a rootless daemon; elsewhere leave the switch unset, so those tests skip |
| `KNIGHT_EMULATE_TESTS=1` | With `KNIGHT_LAB_TESTS=1` and `KNIGHT_JOUST_TESTS=1`, the lab's `emulate` profile: it makes `test_lab_up_emulate_starts_an_ssh_host_and_the_joust_sensor` in `tests/live/test_joust_live.py` build and start the SSH test host beside Falco | No CI step sets it, since the M6 exit test (`tests/live/test_m6_exit.py`) starts the same host in lab-6; by hand, on a rootful Linux daemon |
| `KNIGHT_RUNSC_TESTS=1` | A Docker daemon with gVisor's `runsc` registered | CI's `lab` job. On a Mac only the maintainer runs them, against knight-re, with `KNIGHT_RUNSC_DOCKER_HOST` set to knight-re's forwarded Docker socket (its path is in the `tests/test_runsc.py` docstring), since without it they reach the default Docker socket |
| `KNIGHT_RE_TESTS=1` | knight-re, the confined virtual machine on a Mac ([docs/runtime.md](docs/runtime.md)) | The maintainer, on a Mac with knight-re started; never an agent |
| `KNIGHT_NET_TESTS=1` | knight-net, the confined virtual machine a knight-net engagement's web calls run in, with its rootless Docker daemon and the images loaded into it (`tests/live/test_net_isolation_live.py`) | The maintainer, on a Mac with knight-net started; never an agent. `tests/test_m3b_exit.py` also needs `KNIGHT_NET_TOOLS` naming the tools folder `knight tools install` wrote while Docker Desktop was up, since its macOS mode never asks Docker Desktop anything |
| `KNIGHT_BROWSER_TESTS=1` | A headless Chromium on this machine, with Node.js, `npm ci` and `npx playwright install chromium` done; `npm ci` fetches no browser | Locally; CI does not run them |
| `KNIGHT_LIVE_DNS=1` | Public resolvers on the internet (`tests/test_doh_live.py`) | The maintainer, by hand; never an agent |
| `KNIGHT_REAL_ANCHOR_TESTS=1` | The real root-owned anchor, `/etc/knight/anchor.toml`, which the same CI step installs first with the runner's sudo (`tests/test_anchor_real.py`) | CI's `policy` job only; never on a workstation, and never an agent |

CI's `lab` job runs `KNIGHT_LAB_TESTS=1 PYTHONPATH=src python -m pytest -q -rs` over the files listed in [.github/workflows/ci.yml](.github/workflows/ci.yml), unbuffered and with `-v` so each test's name reaches the log as it starts, under `timeout --signal=ABRT` at 2520 seconds with `-X faulthandler`, so a hang prints every thread's stack before the job's 45 minute limit, then `tests/test_runsc.py` with `KNIGHT_RUNSC_TESTS=1`, then the quickstart guide's commands as `scripts/quickstart.py --ci` prints them, then takes the lab down. A new `KNIGHT_LAB_TESTS` file goes on that list. A live session holds one lab lock ([tests/livelab.py](tests/livelab.py)), so two sessions take turns; every live test runs under an engagement id of its own, and the test that takes the lab down runs last.

## Commits and pull requests

- The subject is `type(scope):` followed by a plain sentence that says what is true after the change, lower case unless it starts with a name. Types in use: `feat`, `fix`, `docs`, `test`, `refactor`, `ci`, `chore`, `build`. Two from the log:
  - `fix(run): lab name lookups run behind a guard open only to Docker's resolver`
  - `test(pipeline): the injection suite runs on a fake container backend, held to Docker's order`
- One logical change per commit. A fix comes with a test that fails before the fix and passes after it.
- Pull requests need all eleven<!--fact:required_checks--> CI jobs green (policy, lab, lab-2, lab-3, lab-4, lab-5, lab-6, lab-7, repo-checks, secrets, workflow-audit), and the maintainer merges them by rebase, so `main` stays linear. The unit tests run in the shard jobs `unit-1`, `unit-2`, `unit-3`, `unit-4` and `unit-5`, which `policy` needs. They are not required checks of their own: `policy` runs whatever they ended in. Its first step fails unless each one passed, on a pull request as on every other run. Run the full suite before every push all the same. Every job in `ci.yml` is either a required check or one of the jobs `policy` needs. A new test module goes on the list of exactly one shard in [.github/workflows/ci.yml](.github/workflows/ci.yml), or `scripts/check_repo.py` fails.
- Never get a commit past a hook or a check by any route: `--no-verify`, `git -c core.hooksPath=<folder>`, changing or unsetting `core.hooksPath` (the main clone and every worktree share it), setting `KNIGHT_AUTHORS_OK`, or editing `.githooks/`, `.gitleaks.toml`, `.gitleaks.local.toml` or `.gitleaksignore` to let a refused change through. When a hook refuses a commit, fix what it names in your own change and commit again; stop and ask when getting past it would take one of the routes above, or when a gitleaks or identity refusal names something you did not add.
- No trailer or line that credits the coding tool or model that wrote the change: no `Co-Authored-By` for a tool, no "Generated with".
- Never add a `Signed-off-by` line unless the person it names asked for it in the task: the Developer Certificate of Origin sign-off is that person's statement, and [CONTRIBUTING.md](.github/CONTRIBUTING.md#developer-certificate-of-origin) asks for it only from contributors who are not maintainers.

## Writing rules

For code comments, docs and commit messages:

- Plain sentences. Spell out each acronym on its first use in each page. Before a pull request opens, `python scripts/acronyms.py --since origin/main` lists each acronym the branch adds in a doc, comment or docstring that nothing spells out; write the words first with the acronym after them in parentheses, add it to [the glossary](docs/glossary.md), or, for one every reader knows, add it to the script's `ALLOWED`. It warns on a "not X, Y" contrast too.
- No em or en dashes and no marketing words. `scripts/check_repo.py` fails on both in Markdown (the word list is `BANNED`), and on compliance claims (`CLAIMS`).
- Examples use documentation address ranges, such as 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 for Internet Protocol version 4 (IPv4) and 2001:db8::/32 for version 6 (IPv6), as listed in [docs/concepts/networking.md](docs/concepts/networking.md), and `example.com` or `.test` names. Never a real company, person or address.
- No personal data anywhere you write, commit messages included: no person's name, handle or email address, and no home directory path or host name. gitleaks reads only the changes, never a commit message, so no hook or CI job checks what you write there.
- Counts and values that the docs repeat carry an invisible fact marker right after the value. [facts.yaml](config/facts.yaml) names the one place each value lives, and its top comment shows the marker. To change a value, change its source and run `python scripts/facts.py --write`, which rewrites every marked copy in the docs and the index in `docs/maintenance.md`; never edit a marked copy by hand. A copy that config/facts.yaml lists under `copies` (code, config, and a few unmarked lines such as the fenced `version:` in `docs/tools/scout.md`) is checked but never written: edit it to match, and `--check` names each one that disagrees. `--check` also fails on a marked copy that disagrees and on an unmarked copy that a fact's pattern finds. Dated history (`docs/research/`, `docs/decisions/`, `docs/lessons.md`) carries no markers.

## Never run

Stop and ask the maintainer instead:

- Outside pytest, signing a scope, an approval or a batch, making or enrolling a key or a passkey, or lifting a halt, by any route: `knight approve`, `knight scope sign`, `knight scope keygen`, `knight approver add` or `knight resume`, the functions behind them in `src/knight/` (`scope.generate_key`, `scope.sign`, `scope.add_approver`, `approval.sign`, `batch.sign`, `audit.resume`), or a test helper such as `tests/livelab.py` `signed`. These are the maintainer's signatures. Inside pytest, a test may call any of them with throwaway keys it makes in its own temporary directory, as `tests/test_scope.py` does.
- Reading, copying or using the maintainer's key files, signed scopes, approvals or batches.
- Reading, changing or deleting anything in the real Knight home, `~/.knight`: halt files, audit chains, `approvals.db`, `approvers.pin`, `knight.toml`, keys, runs, evidence and the knight-re and knight-net stamps. Run `knight halt` only with a scratch home you made and a random engagement id you made (**Knight home** under Setup), because only `knight resume` lifts a halt, and never on a host with the root-owned anchor installed, where the halt lands in the pinned folder, `~/.knight`, whatever `KNIGHT_HOME` names.
- `gh pr merge`, any push to `main` or to a branch the agent did not build itself, any force push, and any other write to this repository's issues or pull requests beyond the one allowed next, `scripts/tool_freshness.py issue` included. When the maintainer asks for it in the task, an agent may push the branch it built to this repository and open one draft pull request for it, with the build report as the body in plain words: what changed and why, the failing-first tests and what each proved, how to try it, and what is left. It never marks that pull request ready for review and never merges. The maintainer reviews and merges. An outside contributor's agent pushes only to the contributor's own fork, when asked.
- `sudo`, or anything that prompts for a password.
- Any scan or request against something outside the bundled lab and the documentation ranges, whether through `knight run`, `knight osint run`, the `KNIGHT_LIVE_DNS=1` tests or any other tool. A private address outside the lab is outside too, since it can be a real host on the local network.
- Deleting lab volumes, or any container, image, network, volume or other data outside the lab's own compose project (`knight-lab`). Leave the lab as you found it: `knight lab down` does not wait for the lab lock a live test session holds (`tests/livelab.py` `hold`), so run it only if you brought the lab up and no live test session is running, and otherwise leave the teardown to `tests/test_lab.py` `test_real_lab_comes_up_isolated_and_goes_down`, which runs last in a live session.
- Any `sandbox/vm/knight-re.sh` or `sandbox/vm/knight-net.sh` command other than `status` (`sandbox/vm/knight-net.sh probe` included) and any `limactl` command other than `limactl list`, so no `limactl shell`, `limactl copy` or `ssh` into knight-re or knight-net and no file under their `LIMA_HOME`, or in the image folder `knight-net-images` beside it, read or written by hand, since each reaches the guest or bytes it wrote outside its sandbox profile ([docs/runtime.md](docs/runtime.md), section 7); starting Docker Desktop while knight-re or knight-net runs; opening or closing the encrypted volume both VMs live on; and any `docker` command typed by hand against knight-re's or knight-net's socket. When `knight doctor` or a test says knight-re or knight-net is stopped, not running or not created, leave it as it is and never follow doctor's hint to start or create it; stop and ask only when the task needs that VM.
- Any edit that weakens a security control, even to make a check or a test pass. Besides the gate, the scope, the approval and the kill switch ([decision 0008](docs/decisions/0008-no-master-override.md)), the controls are the ones below; [docs/threat-model.md](docs/threat-model.md), section 4, [docs/runtime.md](docs/runtime.md) and the files' own comments say what they guard against. An edit that lets more through or checks less in any of them is a stop and ask:
  - knight-re's and knight-net's confinement: the sandbox profiles and the templates in `sandbox/vm/`, `sandbox/vm/knight-net.yaml`, `sandbox/vm/provision-net.sh`, `sandbox/vm/knight-net.sh` and `sandbox/vm/probes/`, `src/knight/confine.py` (`MACH_DENIED`, `_OFF`, `net_problems`, `net_runtime_problems`), and `src/knight/run.py` `isolation_basis` and the knight-net stamp functions (`read_net_stamp`, `net_stamp_refusal`, `bind_net_stamp`, `mark_net_spent`);
  - the egress guard in `sandbox/guard/`, and the lab's internal network with no published ports in `lab/compose.yaml` and its IPv6 half in `lab/compose.ipv6.yaml`;
  - container isolation and the rootless rule: `src/knight/container.py` `container_argv` and `src/knight/run.py` `rootless_refusal` ([decision 0007](docs/decisions/0007-rootless-containers.md));
  - the audit chain's hashes in `src/knight/audit.py`;
  - the owner's proof of authorization: `src/knight/authorize.py` and `config/authorization/` ([decision 0014](docs/decisions/0014-proof-of-authorization.md));
  - the advisor's checks, `src/knight/advisor.py` `check` ([decision 0017](docs/decisions/0017-model-providers-and-advisor.md));
  - the person minimization in `src/knight/osint_parse.py` ([decision 0018](docs/decisions/0018-osint-lane.md));
  - every pin by hash, digest or commit: the hashes in the requirements files, the image digests (`scripts/pins.py`) and the commits the workflows' actions are pinned to (`scripts/check_repo.py`);
  - the guards in `tests/conftest.py`.
- Setting a catalog tool to `current` outside the procedure in [docs/maintenance.md](docs/maintenance.md#swapping-or-adding-a-tool).

## Locate by symbol

In plans, docs and reviews, name code by path and symbol, for example `src/knight/parse.py` `nmap_xml_v1`, not by line number, because lines move.

## Where things live

- `src/knight/`: the harness and the `knight` command (`cli.py`). `gate.py` asks the gate about one call, `run.py` is the run loop for one call, `parse.py` holds the parsers, and `audit.py` the audit chain and the halt.
- `policy/`: the gate, `gate.rego`, and its tests in `*_test.rego`, run with the catalog and the example scope loaded.
- `catalog/tools.yaml`: every tool, with its lanes, risk class, status and origin. How each tool runs is in `profiles/<lane>/`.
- `examples/scope/lab.yaml`: the scope for the bundled lab. The policy tests load it at `data.scope`, and the repo checker validates it against `config/schemas/scope.schema.json`.
- `docs/decisions/`: decision records, `NNNN-short-name.md` with a four-digit number, each with a `Status:` line under its title (proposed, accepted, or superseded by NNNN, with the date) and listed with its status in [docs/decisions/README.md](docs/decisions/README.md), which also says how a record may change. A new record takes the number its plan names, or the one reserved for it in `docs/research/06-build-review.md` (0020 to 0025) or `docs/research/07-editions-and-security.md` (0026 to 0036). When none is named or reserved, ask the maintainer for a number; never take the next free one, since a gap in the index may be reserved.
- `tests/`: unit tests in `test_*.py`; live tests behind the switches above, in those files and in `tests/live/`; the injection suite and the milestone M2 exit test in `tests/injection/`; recorded tool output and other fixtures in `tests/fixtures/`.
- `scripts/`: the repository checks (`check_repo.py`, `facts.py`, `pins.py`), the generator of the forms (`make_forms.py`), and `tool_freshness.py` for the freshness workflow, which is switched off in this repository for now.
- `lab/`: the bundled lab. `compose.yaml` holds Juice Shop on an internal network with no route to the internet, `compose.ipv6.yaml` gives that network its unique local IPv6 /64 and the services their fixed addresses in it, and `lure/` the injection suite's hostile services. `knight lab up` starts it (`--injection` adds the hostile services), `knight lab status` checks it and `knight lab down` removes it.

## Read next

- [docs/README.md](docs/README.md): the reading order and an index of the documents.
- [docs/how-knight-decides.md](docs/how-knight-decides.md): which choices are code, formula, model or person.
- [docs/maintenance.md](docs/maintenance.md): where facts live, how tools are reviewed, swapped and attached, and versioning.
- [SECURITY.md](.github/SECURITY.md): how to report a vulnerability in Knight, privately.
- [CONTRIBUTING.md](.github/CONTRIBUTING.md): the full ground rules, the checks and the sign-off.
