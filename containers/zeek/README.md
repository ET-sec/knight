# zeek

The image of the capture lane's `zeek` tool. It reads one stored recording that a `tshark` capture call of the same engagement and target left as its sealed evidence, with no network, and prints the rows of five of Zeek's logs for `parse.zeek_v1`. The catalog lists `zeek` as `current`, class `analyze`, with one profile, `profiles/capture/zeek.yaml`. [docs/tools/capture.md](../../docs/tools/capture.md) says what the lane does with a recording.

## What it holds

| File | Version | Upstream | License |
|------|---------|----------|---------|
| `/usr/local/zeek/bin/zeek` and its base scripts, from Zeek's own image | 9.0.2, image published 2026-12-02 | https://zeek.org | BSD-3-Clause |
| `/opt/knight/knight_rows.zeek`, the script that prints the rows | Knight's own, this folder | this repository | Apache-2.0 |
| `/usr/local/bin/knight-wrapper`, the in-image wrapper | Knight's own, `sandbox/wrapper/` | this repository | Apache-2.0 |

`harden.py` takes out python3, perl, git, jq, net-tools, procps, both shells and every program in Zeek's bin folder but `zeek`, at build time, and fails the build if any is left. Zeek's base scripts all stay loaded, so a connection's `service` still names protocols whose logs no row is printed for.

## What `knight_rows.zeek` does

- **It prints the rows itself.** Zeek's own log writers are off (`Log::enable_local_logging`), so Zeek writes no file. Each writer runs on a thread of its own, and five of them on one pipe could tangle two long rows; a client on the segment chooses how long a URL is. The script prints from Zeek's one script thread, so each row comes out whole and in order.
- **It prints the keys `zeek_v1` reads and no other**, for the `conn`, `dns`, `http`, `ssl` and `ftp` logs.
- **No user name leaves it, and no password but one in a web address's path.** Zeek's capture of File Transfer Protocol (FTP), HTTP and Socket Secure (SOCKS) proxy passwords stays off (`FTP::default_capture_password`, `HTTP::default_capture_password`, `SOCKS::default_capture_password`), and a user name is printed as `<hidden>`, but for an empty one or one of Zeek's guest names (`FTP::guest_ids`), which name nobody.
- **A web address leaves Zeek without its query.** It is printed up to its first `?`, beside `uri_query`, whether a `?` stood in it. An address written with its host, one that does not begin with one slash alone, is printed whole as `<hidden>` when it holds an `@` anywhere (`web_address`): Zeek hands the script the address with its `%XX` already read, so a password that held `%2F` or `%3F` shows a `/` or a `?`, and the `@` is looked for before any cut; a host is printed with no user before it. A password in the path itself still leaves, as the path ([LIMITATIONS.md](../../LIMITATIONS.md)).
- **The last row says the answer is whole.** Once Zeek is done, the script prints `{"_path":"knight_end","rows":N,"packets":P,"violations":V,"gaps":G}`: the rows its five handlers began, each counted on its handler's first line, so a handler that fails on the way leaves a count and no row, the packets Zeek read (its `raw_packet` events), and the protocol violations and stream gaps Zeek met, each counted as often as Zeek met one. `zeek_v1` refuses a last row without the two counts. `zeek_v1` refuses a stream without it or whose count of rows is another, and the run loop refuses one whose packets are not the capture record's own count, and takes rows only from a recording of a link type a probe has shown Zeek reads, Ethernet so far. The row is printed from an event raised by the last handler of `zeek_done`, so it comes after every row Zeek's own scripts write at the end.
- **What is inside a tunnel is not read.** It names addresses off the segment. Zeek's seven tunnel analyzers are off (`Analyzer::disabled_analyzers`). `Tunnel::max_depth = 0` does not do this in 9.0.2: each analyzer checks the depth only of a packet already inside a tunnel, so the first one opens. If a connection inside a tunnel is seen all the same, the script ends Zeek with exit 41 before a row of it is printed.
- **Too much to read ends the run.** The script counts the records its rows give the parser (a row that names a login gives two) and the bytes it prints, and ends Zeek with exit 40 before either passes `zeek_v1`'s caps: 100,000 records or 16 MiB. The run loop says the recording holds more than Knight reads (`src/knight/run.py` `READ_EXITS`), never that the parser failed.
- `-C` on the command line: a sensor sees its own host's packets before the network card fills in the checksum, and Zeek would drop them.

## What a probe measured

The probes ran the script as it stood on 2026-12-22. What was changed since, the last row with its packet count, the web address cut at its query and its user, and perl taken out, was written after them and has not run, and so were two later changes: the count on each handler's first line, and an address written with its host and holding an `@` hidden whole, by the script's `web_address`. Two probes ran this script on this image with made-up recordings, no network and no pull. The last rows still print at the end of a recording. An FTP login and an HTTP login each give one login row, and an anonymous FTP visit none. No user name or password was in what Zeek printed. A row longer than one pipe write came out whole. A recording past the cap ends with exit 40. TLS version and cipher come from whole packets, and **from a `first_128_bytes` recording they do not**: Zeek gives a `conn` row alone. A lookup inside each of nine kinds of tunnel left no row with the analyzers off, and with them on again the run ended with exit 41 and no row from inside.

## How it is held

Zeek signs its source archive and no image. `tool.lock` pins `zeek/zeek:9.0.2` by the digest of its multi-platform index, and its trust row in `config/supply/trust.yaml` is `registry_digest` and pins no identity. `supply.ORDERED` (`src/knight/supply.py`) holds zeek by its fingerprint, that digest, by the maintainer's order of 2026-12-27, so `knight tools install` takes this image and no other. The path of the second source, the same digest on Amazon's public registry, is to be checked. The base images are pinned by digest and the build fetches nothing else.

## What the container gets

No network at all, and no egress guard, since other people's traffic goes in (`run.call_isolation`). User 65534, no capability, a read-only root. The recording reaches it as input frames on standard input, opened in memory from the sealed store and never written in plaintext (`run.capture_member`); the in-image wrapper checks it against its hash and hands it to Zeek, which reads it with `-r -`.

## What is not shown yet

The image has not been built or scanned by any Knight check. The probes ran Zeek's own image with the script mounted, not this build.

## Bumping a version

Take a release at least 7 days old. Change the tag and digest in `tool.lock`, the `FROM` line and `version` in the profile, and read the new image's digest on Amazon's public registry too. Read Zeek's source at the new tag for the three password options, `FTP::guest_ids`, the tunnel analyzers and how they check their depth, and the fields `knight_rows.zeek` reads; the build's `--parse-only` step fails on an option that is gone, never on one that changed its meaning. Then run `scripts/check_repo.py`, `tests/test_zeek.py` and the Zeek tests of `tests/test_parse.py` and `tests/test_run.py`.
