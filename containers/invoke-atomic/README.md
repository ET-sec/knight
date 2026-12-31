# invoke-atomic

The image of the emulate lane's `invoke-atomic` tool. It runs one listed Atomic Red Team test on one host over one PowerShell remoting session over Secure Shell (SSH), runs the test's cleanup, closes the session and exits. `invoke-atomic` becomes `current` with its run profile, `profiles/emulate/invoke-atomic.run.yaml`; a call fails at the tool until this image is built again, since the earlier build does not take the key on standard input.

## What it holds

| File | Version | Upstream | License |
|------|---------|----------|---------|
| PowerShell, the self-contained Linux build, less its package module | 7.7.1 | https://github.com/PowerShell/PowerShell | Massachusetts Institute of Technology (MIT) License |
| Invoke-AtomicRedTeam | 2.3.0 | https://github.com/redcanaryco/invoke-atomicredteam | MIT |
| The Atomic Red Team technique file of each allowlisted test | commit a0e3f9bc | https://github.com/redcanaryco/atomic-red-team | MIT |
| openssh-client and the ten packages it needs beyond the base | Ubuntu 24.04, snapshot 2026-12-01 | https://snapshot.ubuntu.com | per package |

The bases are `ubuntu:noble` (used only to unpack PowerShell) and `mcr.microsoft.com/dotnet/runtime-deps:10.0-noble`, each pinned by the digest of its multi-platform index. PowerShell's own package module, `Microsoft.PowerShell.PSResourceGet`, is removed as PowerShell is unpacked, since nothing here installs a package and 7.7.1 still bundles it with two libraries that have known flaws; the self-test fails a build that holds it.

## How it is held

None of the upstreams signs a release in a form Knight checks, so `config/supply/trust.yaml` gives `invoke-atomic` a row of kind `none` and `src/knight/supply.py` lists it in `NO_IDENTITY_EXEMPT`. Instead:

- `tool.lock` pins every file by SHA-256.
- `Dockerfile` fetches each file by one `ADD --checksum=sha256:` line naming that address and hash. The Docker build refuses a file whose bytes differ.
- `supply.pin_problems` (`_checked_adds`) refuses any other `ADD`, any `RUN` that fetches, and any base not pinned by digest.
- Nothing is fetched at run time. `run.ps1` never calls `-GetPrereqs`, and every allowlisted test has no dependencies.

A second place to compare each hash: the release's `hashes.sha256` for PowerShell, the PowerShell Gallery's package hash for the module, and the snapshot's `Packages` index for each Ubuntu package. The technique file has none beyond its commit; `tests/fixtures/invoke-atomic/T1082.yaml` is a copy held to the lock's hash, so a test can read the allowlisted test.

The image builds for amd64 only: the Ubuntu snapshot archive serves no arm64 packages, so a build on another architecture stops with one fixed line (`LIMITATIONS.md`).

## No YAML parser

Invoke-AtomicRedTeam reads each Atomic file through `ConvertFrom-Yaml`, a function of powershell-yaml, whose bundled YamlDotNet has a known flaw and no fixed release. By the owner's answer of 2026-12-22 the image holds neither. `scripts/make_atomic_json.py` reads `allowlist.yaml` and each pinned Atomic file where a person reviews the result, and writes one tree per file, `yaml/<sha256>.json`, named by the YAML file's SHA-256. In the image `Knight-YamlTable.psm1` gives `ConvertFrom-Yaml`: it hashes the text it is handed, returns the stored tree, and refuses any other text. The build empties the one line of the module's manifest that requires powershell-yaml. `scripts/check_repo.py` fails when a tree is missing, extra or not what the script writes.

After a change to `allowlist.yaml` or a new Atomic file, run `python scripts/make_atomic_json.py`, delete any tree it names as no longer used, and write each tree's own SHA-256 in the `$TreePins` table of `selftest.ps1`, which the build holds the stored trees to.

## The entry point and the allowlist

`run.ps1` takes five typed arguments (`-HostName`, `-Port`, `-HostPublic`, the host's ssh-ed25519 public key body from the signed scope, `-Technique` and `-TestGuid`) and refuses any value off its fixed shape before it reads anything. The client key comes as one frame on standard input: a 4-byte big-endian length and `<user name>:<key>`, the key an unencrypted Ed25519 private key in base64url. It is read once, held to the store's bounds with nothing after it, and written owner-only into `/tmp/knight-atomic`, a folder made owner-only for the call on the memory-backed `/tmp`; that file is the only copy. The key is decoded byte by byte with no string made of it and written through an unbuffered stream, so every buffer `run.ps1` holds it in is one it zeroes; the `ssh` process that reads the file is outside it. The folder goes in a `finally` on every path. A folder already there is refused. It refuses a test that `allowlist.yaml` does not list before it opens a session. It opens one SSH session that trusts the one host key it was given, with strict host key checking, batch mode, this identity alone, no agent and no forwarding of any kind, so the host, which runs attack tests, cannot use the key; runs the test; runs the cleanup whether or not the test ran; and closes the session in a `finally`. Every stream of the module's two calls and of the imports goes to `$null`, and `run.ps1` shuts its console before the session opens, since two writers pass that redirect: PowerShell prints what `ssh` says on the console, and a host's PowerShell server can ask this side's console to write a line. So the execution log is the whole of standard output. It uses no Windows Remote Management (WinRM).

`allowlist.yaml` holds two tests: T1082 `cccb070c` "List OS Information", and the one the actor `lab-discovery` names, T1087.001 `f8aab3dd` "Enumerate all accounts (Local)", which copies `/etc/passwd` to one file under `/tmp` that its cleanup removes. Each runs on linux with no elevation and no dependency. The actor's steps T1135, T1069, T1049 and T1033 have no Atomic test at the pinned commit that keeps those promises, and T1018's one test that does, `6fc814cb`, searches from `/` with no input `run.ps1` can change, so on a host with a network mount it would read other systems' files; all five stay unknown. The one list serves every emulation host.

## The execution log and the exit code

`run.ps1` names `Knight-ExecutionLogger.psm1` with `-LoggingModule`. The module's own default logger looks up an address with `ip`, which this image does not hold, so it raised on every real run and wrote no row. Knight's logger writes one JSON line per test run from fixed fields (format, technique, guid, start and stop times in UTC, exit code and process id as whole numbers or null) and looks nothing up; it keeps no host name, user, address, test name or command text. The cleanup call writes no row; its reply is judged as the next paragraph says.

The exit code follows the test's own outcome: 0 only when the log holds exactly one row of this test whose exit code is 0. A command that exited non-zero, or a log with anything else in it, gives 5. The module raises nothing when a cleanup's command exits non-zero or runs past its 120 seconds, and drops its reply, so `Watch-KnightCleanup` puts Knight's own hook in the module, which keeps the reply, and `Get-KnightCleanupOutcome` judges it: anything but one reply, in its time, with exit code 0 gives 6, whatever the test did. A test the module skipped (its platform not listed) has no cleanup either, so it gives 6. A test the module stopped at its 120 seconds gives 7, whatever its cleanup did, since its command may still be running on the host. A session that does not open gives 4, or 8 when `ssh` says that the host did not show the key it was given. The log lives in the call's own folder, is made new and empty before anything reaches a host, and is printed on standard output once the cleanup has run, which is where the harness reads it (`invoke_atomic_v1`). Each argument is matched to its shape up to `\z`, the true end of the string, since in .NET `$` also matches before a final line feed.

`selftest.ps1` checks all of this when the image is built, with no network, as the image's own user: one write leaves one row, each outcome, a trailing line feed on each of the five arguments, a port off its shape, every frame out of its form, a work folder already there, no work folder left after any run, and each session option, read item by item from the one `$Ssh` block of `run.ps1`, with one `New-PSSession` that passes it and nothing that changes it after. It then runs `run.ps1` whole over a stand-in `ssh` that starts a PowerShell server in the build itself: a host that answers as it should, one that prints a perfect false row on every road it has, one that drops the session during the test, one that shows another key and one that refuses the connection. It makes its own throwaway key with `ssh-keygen` to do so. It also hashes every file under `/opt/atomics` against the pin the build fetched it by and holds the folder to the allowlisted techniques' files and no other, so a `RUN` that copies a file into the folder, or names its path built from parts, fails the build; it lists every entry, links included and never followed, and fails on a link or on any entry but a pinned file or a folder on the way to one; `tests/test_invoke_atomic_folder.py` holds that pin table to the `ADD` lines and `tool.lock`. Any failure fails the build. Modules load by full path from the image's own folder, never from `HOME`, which is `/tmp` and writable.

## The Atomic files at build time

`scripts/check_repo.py` binds each allowlisted technique to the one Atomic file the Dockerfile fetches to its place, by reading the Dockerfile's text and the fixture copy under `tests/fixtures/invoke-atomic/`. Text cannot show a `RUN` that copies into `/opt/atomics` named whole, or one that builds that path from parts. So `selftest.ps1` hashes each file under `/opt/atomics` against its pin and holds the list of them to the allowlist's techniques and no other, and `tests/test_check_repo_emulate.py` holds those pins equal to `config/emulate-techniques.yaml`'s `file_sha256` and fails if the folder changes while `selftest.ps1` holds no such step. The image built before it has no such step; the next build of this folder has it.

## Bumping a version

Change the address and SHA-256 together on the `ADD` line and in `tool.lock`, checked against the second source above, for a release at least 7 days old. Then run `scripts/check_repo.py` and `tests/test_invoke_atomic_folder.py`. A new Atomic Red Team test needs its technique file added the same way, an allowlist entry, and a fixture copy for the allowlist test.
