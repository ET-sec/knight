# tshark

The image of the capture lane's `tshark` tool. It holds one program of Wireshark, `dumpcap`, which records the frames on a network interface and decodes none of them. The catalog lists `tshark` as `current`, class `capture`, with one profile, `profiles/capture/tshark.yaml`. [docs/tools/capture.md](../../docs/tools/capture.md) says what the lane does with a recording.

## What it holds

| File | Version | Upstream | License |
|------|---------|----------|---------|
| `/usr/bin/dumpcap`, built from Wireshark's source | 5.0.1, released 2026-12-16 | https://www.wireshark.org | GNU General Public License, version 2 or later |
| `/usr/local/bin/knight-wrapper`, the in-image wrapper | Knight's own, `sandbox/wrapper/` | this repository | Apache-2.0 |

It holds no tshark, no Wireshark, no protocol dissector and no reader of a capture file. Wireshark's dissectors have a long list of security advisories, and here none of them is in the container that holds `NET_RAW`.

Copyleft source: upstream's own, unmodified.

## How it is held

Wireshark signs no release file. It publishes one list of each release's file hashes, `SIGNATURES-<version>.txt`, signed with OpenPGP.

- `tool.lock` pins the source tarball by its Secure Hash Algorithm 256 (SHA-256) and size, and names that list.
- `config/supply/trust.yaml` pins the release key by fingerprint and by the hash of its file, with kind `openpgp_list`.
- `knight tools install` fetches the list, checks it with `gpgv` against that key alone, and refuses unless the list names the same hash for the tarball as the lock does. Then it fetches the tarball and checks its bytes (`src/knight/supply.py` `verify_openpgp_list`).
- The build copies that verified file and fetches nothing of Wireshark's. Alpine packages are pinned by version and the base images by digest.

So tshark is not on the list of tools that install with no signer identity.

## What the container gets

The harness adds three things to this profile's container and to no other ([decision 0007](../../docs/decisions/0007-rootless-containers.md), the note of 2026-12-22): the network of the sensor host the signed scope names, the capability `NET_RAW`, and root as the user inside the container, whatever user this image names, since `NET_RAW` gives a powerless user nothing. No profile can ask for any of them.

- `dumpcap` is built with libcap, and it drops every capability it holds once the interface is open, before it reads a packet. The packet socket it opened stays open.
- It runs under `sandbox/seccomp/tshark-capture.json`, which allows a packet socket and a netlink socket and no other, and refuses the calls that open or accept a connection and the ones that trace another process. A packet socket can still send a forged frame, to the sensor host's own loopback too, which no such filter can stop.
- Process 1 in the container is Knight's in-image wrapper, which starts dumpcap and passes its bytes on. It keeps whatever the container was started with, `NET_RAW` at most, for the whole capture. It reads nothing the segment sent but as bytes to copy.
- Its command line is held word for word by `src/knight/profile.py` `RECORDING_ARGV`.

## What is not shown yet

The image has not been built or scanned by any Knight check. Its live test is `tests/live/test_capture_live.py`.

## Bumping a version

Take a release at least 2 days old. Change the version, address, size and hash in `tool.lock`, the list's address beside them, the `COPY` line and the `cmake -S` folder in `Dockerfile`, and `version` in the profile. Read the hash from the signed list, never from the download page. Check that `dumpcap` still knows each flag of `RECORDING_ARGV`, still writes only the block kinds `parse.tshark_v1` takes, and still drops its capabilities in `capture_loop_open_input`. Then run `scripts/check_repo.py`, `tests/test_tshark.py` and the tshark tests of `tests/test_parse.py`.
