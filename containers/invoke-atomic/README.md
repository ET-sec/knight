# invoke-atomic

The image of the emulate lane's `invoke-atomic` tool. It runs one listed Atomic Red Team test on one host over one PowerShell remoting session over Secure Shell (SSH), runs the test's cleanup, closes the session and exits. The catalog lists `invoke-atomic` as `proposed`, so the gate refuses every call to it until a later change adds its run profile and promotes it.

## What it holds

| File | Version | Upstream | License |
|------|---------|----------|---------|
| PowerShell, the self-contained Linux build | 7.7.0 | https://github.com/PowerShell/PowerShell | Massachusetts Institute of Technology (MIT) License |
| Invoke-AtomicRedTeam | 2.3.0 | https://github.com/redcanaryco/invoke-atomicredteam | MIT |
| powershell-yaml, which Invoke-AtomicRedTeam requires | 0.4.12 | https://github.com/cloudbase/powershell-yaml | Apache-2.0 |
| The Atomic Red Team technique file of each allowlisted test | commit a0e3f9bc | https://github.com/redcanaryco/atomic-red-team | MIT |
| openssh-client and the ten packages it needs beyond the base | Ubuntu 24.04, snapshot 2026-12-01 | https://snapshot.ubuntu.com | per package |

The bases are `ubuntu:noble` (used only to unpack PowerShell) and `mcr.microsoft.com/dotnet/runtime-deps:10.0-noble`, each pinned by the digest of its multi-platform index.

## How it is held

None of the upstreams signs a release in a form Knight checks, so `config/supply/trust.yaml` gives `invoke-atomic` a row of kind `none` and `src/knight/supply.py` lists it in `NO_IDENTITY_EXEMPT`. Instead:

- `tool.lock` pins every file by SHA-256.
- `Dockerfile` fetches each file by one `ADD --checksum=sha256:` line naming that address and hash. The Docker build refuses a file whose bytes differ.
- `supply.pin_problems` (`_checked_adds`) refuses any other `ADD`, any `RUN` that fetches, and any base not pinned by digest.
- Nothing is fetched at run time. `run.ps1` never calls `-GetPrereqs`, and every allowlisted test has no dependencies.

A second place to compare each hash: the release's `hashes.sha256` for PowerShell, the PowerShell Gallery's package hash for both modules, and the snapshot's `Packages` index for each Ubuntu package. The technique file has none beyond its commit; `tests/fixtures/invoke-atomic/T1082.yaml` is a copy held to the lock's hash, so a test can read the allowlisted test.

The image builds for amd64 only: the Ubuntu snapshot archive serves no arm64 packages, so a build on another architecture stops with one fixed line (`LIMITATIONS.md`).

## The entry point and the allowlist

`run.ps1` takes typed arguments (host, user, key file, known hosts file, technique, test guid, execution log path) and refuses any value off its fixed shape, before it reads anything. It refuses a test that `allowlist.yaml` does not list before it opens a session. It opens one SSH session with `StrictHostKeyChecking=yes`, runs the test, runs the cleanup whether or not the test ran, and closes the session in a `finally`. It uses no Windows Remote Management (WinRM).

`allowlist.yaml` holds one test, T1082 `cccb070c` "List OS Information", until the first adversary profile's actor is chosen.

## The execution log and the exit code

`run.ps1` names `Knight-ExecutionLogger.psm1` with `-LoggingModule`. The module's own default logger looks up an address with `ip`, which this image does not hold, so it raised on every real run and wrote no row. Knight's logger writes one JSON line per test run from fixed fields (format, technique, guid, start and stop times in UTC, exit code and process id as whole numbers or null) and looks nothing up; it keeps no host name, user, address, test name or command text. The cleanup call writes no row.

The exit code follows the test's own outcome: 0 only when the log holds exactly one row of this test whose exit code is 0. A command that exited non-zero, a test the module skipped (its platform not listed), or a log with anything else in it gives 5. An execution log path that already exists is refused. Each argument is matched to its shape up to `\z`, the true end of the string, since in .NET `$` also matches before a final line feed.

`selftest.ps1` checks all of this when the image is built, with no network, as the image's own user: one write leaves one row, each outcome, and a trailing line feed on each of the seven arguments. Any failure fails the build. Modules load by full path from the image's own folder, never from `HOME`, which is `/tmp` and writable.

## Bumping a version

Change the address and SHA-256 together on the `ADD` line and in `tool.lock`, checked against the second source above, for a release at least 7 days old. Then run `scripts/check_repo.py` and `tests/test_invoke_atomic_folder.py`. A new Atomic Red Team test needs its technique file added the same way, an allowlist entry, and a fixture copy for the allowlist test.
