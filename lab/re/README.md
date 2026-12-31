# lab/re: the reverse engineering lab's binaries, as sources

This folder holds the sources of the lab's reverse engineering targets and the pinned toolchain that builds them. No binary is committed: `build.sh` rebuilds all six from source as arm64 alone (`--platform linux/arm64`), the one kind of machine they were shown on, and `manifest.json` records the SHA-256 hash of each, beside the base image and the snapshot that made them.

## What each binary is

All six come from one small C program, `src/heapbox.c`. It reads a length and a record body from stdin, copies the body into the first of two 64-byte heap buffers through the function `copy_record`, prints how many bytes it copied, frees both buffers and exits 0. `copy_record` never checks the length against its 64-byte destination: that is the planted heap overflow. The patched twin is the same source built with `-DKNIGHT_FIXED`, where `copy_record` returns at once for a length over 64.

| Binary | What it is |
|---|---|
| `heapbox-aarch64-linux-gnu` | the planted build, an arm64 Linux ELF with its symbols |
| `heapbox-aarch64-linux-gnu-stripped` | the same binary after `strip` |
| `heapbox-fixed-aarch64-linux-gnu` | the patched twin, arm64 Linux ELF |
| `heapbox-x86_64-linux-gnu` | the planted build, an x86-64 Linux ELF with its symbols |
| `heapbox-fixed-x86_64-linux-gnu` | the patched twin, x86-64 Linux ELF |
| `heapbox-x86_64-w64-mingw32.exe` | the planted build as a Windows PE, from MinGW-w64 |

In `manifest.json`, `planted_offset` is the address of the planted function in the two unstripped planted ELFs, read with the target's `nm`. It is null for the stripped, fixed and PE builds.

## No triggering input

No input that triggers the overflow exists in this repository: no test, fixture or comment holds one. The crash and fuzz stages come after M7.

## Rebuilding

```sh
sh lab/re/build.sh <tmp dir>
sh lab/re/build.sh <tmp dir> --check
```

The folder must be new or empty. `build.sh` builds the toolchain image `knight-lab/re-toolchain:dev` from `toolchain/Dockerfile` as arm64, the only step that reaches the network. It then copies `src/` and the `Makefile` into the folder and runs `make` in the image with `--network none`, a read-only root and `SOURCE_DATE_EPOCH=1764547200`, and prints `sha256 name` for each output, sorted. With `--check` it compares those lines with `manifest.json` and exits 1 on any difference.

The Makefile holds the flags that make the bytes repeat: `-O2 -g0 -fno-ident -ffile-prefix-map=/src=.` on every compile, `-Wl,--build-id=sha1` on the ELF links and `-Wl,--no-insert-timestamp` on the PE link.

## The toolchain image

The base is `debian:trixie-20261123-slim`, pinned by its multi-platform index digest. It is Debian's dated name, so the daily freshness lookup can say when a newer one stands. Every package comes from the Debian snapshot of 2026-12-01T00:00:00Z and is pinned to its exact version: `gcc`, `make`, `binutils`, `gcc-mingw-w64-x86-64-win32` and the x86-64 cross pair, `gcc-x86-64-linux-gnu` and `binutils-x86-64-linux-gnu`. The image refuses to build on anything but arm64, and so does the Makefile. `manifest.json` records the base's digest and the snapshot's date beside the hashes they made, and `tests/test_lab_re.py` holds the Dockerfile equal to them: a bump of either alone, a Dependabot pull request among them, fails until the six are built again and all three are recorded together. It fails in the daily run on `main`, and on a pull request once the unit tests run there, which until the debut they do not. `toolchain/platform` names `linux/arm64`, so the daily freshness scan builds and scans this image on an arm64 runner, and a run there that gives no result reads `NOT SCANNED`. The image is frozen: the scan prints the fixable flaws it finds in it under Frozen, and they keep no issue open ([docs/tool-freshness.md](../../docs/tool-freshness.md)).

Two more packages are installed first, `ca-certificates=20250419+deb13u1` and `openssl=3.5.9-1~deb13u1`. The base ships no CA bundle, so apt could not check the snapshot's https certificate. The first step fetches only these two over http from the same snapshot; every other package then installs over https. On both steps apt checks the snapshot's signed InRelease file with the base's own `debian-archive-keyring`.

## What is owed

- **The rebuild in CI** is owed to pull request 5, on an arm64 runner: one kind of machine builds, since an amd64 host may link another build of the C library into every program.
- **The live run.** `examples/scope-re/lab-re.yaml` lists these hashes, and a test holds it equal to `manifest.json`. It stands in a folder of its own because one folder holds one scope. The tests of `tests/live/test_m7_exit.py` that read the programs run only on a Mac with knight-re, and none has run yet.
