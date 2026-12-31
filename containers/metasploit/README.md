# metasploit

The image of the infra lane's `metasploit` tool, check only. It checks one allowlisted Metasploit module against one host through `msfrpcd`, Metasploit's MessagePack remote procedure call (RPC) daemon, and prints the check code. It never runs a module. The profile that calls it, `metasploit.check`, is not written yet; no call runs this image until it stands with the gate rule on the module family (`policy/gate.rego` and `src/knight/run.py`).

## What it holds

| File | Version | Upstream | License |
|------|---------|----------|---------|
| Metasploit Framework, Metasploit's own Docker image | 6.5.14 | https://github.com/rapid7/metasploit-framework | BSD-3-Clause |
| `driver.rb`, `selftest.rb`, `allowlist.yaml`, `upstream.sha256` | this folder | Knight | Knight's license |

The base is `metasploitframework/metasploit-framework:6.5.14`, pinned by digest. It holds the framework, Ruby 3.4.13 on Alpine and the gems the framework needs, the `msgpack` gem among them. The build fetches nothing.

## How it is held

Docker Hub signs nothing Knight checks, so `config/supply/trust.yaml` gives `metasploit` a row of kind `registry_digest` whose `cooldown_days` is 7, and the folder is held by its pins alone:

- The one base is pinned by digest. Version 6.5.14 was published 2026-12-03, more than 7 days before it was pinned.
- No `RUN` fetches anything and none runs a here-document (`supply.pin_problems`, `_fetches`). Every `RUN` runs with `--network=none`.
- The second source is the release tag 6.5.14 in the upstream repository, compared file by file with the image. `upstream.sha256` holds the SHA-256 of five files at that tag: the allowlisted module, `modules/exploits/multi/http/apache_couchdb_erlang_rce.rb`; msfrpcd's two RPC files, `lib/msf/core/rpc/v10/rpc_module.rb` and `lib/msf/core/rpc/v10/service.rb`; and the two on the credential and bind path, `msfrpcd` and `plugins/msgrpc.rb`. The build's self-test hashes the image's copy of each and fails the build on any difference, so an image doctored in any of those files does not build. It is a check of those five files, not of the whole framework: the rest of the image is held by its digest alone. The allowlist's `source_sha256` is the module's line in that file. On 2026-12-22 the five files read out of the pinned image were byte for byte the files at the tag, each fetched from the tag and compared by the lane.

`tool.lock` is not in this folder yet. `supply.lock_problems` refuses a lock whose tool has no build folder in `catalog/tools.yaml`, and the catalog's `wrapper: containers/metasploit/` line comes with the half that holds the catalog's lock. `tests/test_metasploit_folder.py` builds the entry that half commits and holds the folder to it with `supply.pin_problems` now. `metasploit` is not on `supply.NO_IDENTITY_EXEMPT`, so `knight tools install` does not take it.

The image builds for linux/amd64 only: Docker Hub publishes this image for linux/amd64 alone (every tag read 2026-12-22), and a build on another architecture stops at the first step with one fixed line. `scripts/check_images_arch.py` wants linux/arm64 as well for every base and refuses this one; whether that check takes an amd64-only base is the owner's decision (still open on 2026-12-22), and nothing here exempts it.

The base gives `ruby` and `nmap` two file capabilities, `cap_net_raw` and `cap_net_bind_service`. A Knight container drops every capability and the kernel refuses to run a file whose capabilities it cannot grant, so the build removes both files' capabilities.

## The driver

`driver.rb` is the entry point. It reads one JSON object on standard input, at most 4096 bytes, with exactly four keys:

| Key | Shape | Meaning |
|-----|-------|---------|
| `module` | a reference `allowlist.yaml` lists | the module whose check runs |
| `rhosts` | one dotted IPv4 address | the host |
| `rport` | a whole number from 1 to 65535 | the port the check connects to first |
| `dist_port` | a whole number from 1 to 65535 | the one further port the check may reach |

It reads standard input for at most 30 seconds in all, and refuses a request that has not ended by then. It refuses any other key, a missing key and any value off its shape, and a host in 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4 or 255.255.255.255: this host, link-local addresses (the cloud metadata service among them), multicast and broadcast. It refuses to start when the module's source in the image is not the one its reviewer read (`source_sha256`). Then it:

1. holds that 127.0.0.1 refuses a connection on port 55553, and stops with `the RPC port on 127.0.0.1 answered before msfrpcd started` otherwise;
2. starts `msfrpcd` bound to 127.0.0.1 on port 55553 with no Transport Layer Security (TLS) and no database, as a user and password made at random for this call. Both go in `msfrpcd`'s environment, never on its command line, and its output goes to `/dev/null` since `msfrpcd` prints the password. Its `HOME` is a new folder under `/tmp`.
3. waits until the port has a listener and holds that every listener on it is a socket the `msfrpcd` it started holds open (`/proc/net/tcp` against `/proc/<pid>/fd`), so the user and password go to that child alone;
4. logs in, and holds the token in memory alone;
5. sends one `module.check` with `RHOSTS` and `RPORT` and no other option;
6. polls `module.results` until the check ends, for at most 240 seconds, then sends `module.ack` and `auth.logout`;
7. stops `msfrpcd` and prints one JSON line, `{"code":"<check code>","module":"<reference>"}`.

Every RPC goes through one function, `KnightDriver.rpc`. Its method must be on `METHODS`, a frozen list of five: `auth.login`, `module.check`, `module.results`, `module.ack` and `auth.logout`. Any other method, `module.execute` above all, is refused before a connection opens. `module.check` goes once per container, because the check of the first module keeps its signed-in socket open and no module instance may outlive the call. The function connects to 127.0.0.1 alone and takes no proxy from the environment. `msfrpcd`'s port is never published, and the image exposes none.

A refusal prints `knight-metasploit: refused: <reason>` on standard error and exits 2. A failure prints `knight-metasploit: failed: <reason>` and exits 1, naming only an exception's class when Knight did not write its message. Neither line, nor the verdict, carries the password or the token.

The distribution port is typed and held to its shape here, but the module has no option for it: the check connects to every port the target's port mapper names. So the call's network pin admits exactly the two ports, `rport` and `dist_port`, and a reply naming any other is refused at connect. That pin is the harness's.

## The allowlist

`allowlist.yaml` opens with its format line and states its entry rule: a module enters only with the line that its check reads the target and changes nothing on it, and a module whose check changes the target does not enter, whatever its family. Module families are a closed set: `families` is the fixed list the driver also holds, with the one family in use, `default_credential`.

It holds one module, `exploit/multi/http/apache_couchdb_erlang_rce`, check only. Its check asks the Erlang port mapper for CouchDB's node, then completes the Erlang distribution handshake with the former default cookie `monster` and sends no command. Against CouchDB 3.2.1 in the lab (CVE-2022-24706) it reads Vulnerable.

## The self-test

`selftest.rb` runs when the image is built, as the image's own user, with no network. It sends `module.execute`, `console.write` and six more methods off the list through `KnightDriver.rpc` and holds each refused with no connection made to a live loopback listener, which a listed method does reach. It holds the second `module.check` refused, the request's deadline and bound, every request shape and special address above refused, the allowlist's shape and its closed family set (with nine broken copies refused), the five files against their hashes at the upstream tag, the port checks, the check code read from each form `module.results` gives, and the verdict line's two keys.

Last it drives the whole call path. Only `msfrpcd`'s start is stubbed: a forked child of the self-test plays `msfrpcd` on 127.0.0.1 at port 55553 and logs each message it gets. `KnightDriver.check` must send `auth.login` with the call's user and password, one `module.check` with exactly `RHOSTS` and `RPORT` at their typed values, `module.results` until the check completes, `module.ack` and `auth.logout`, in that order, return the check code and stop the child; `KnightDriver.main`, fed a request on a pipe, must print the verdict line alone and return 0. It prints `knight-selftest: ok, <n> checks`; any failure fails the build.

The self-test never starts the real `msfrpcd`. The first run of the whole path with it is the lab run against 3.7's CouchDB service.

## Bumping a version

Change the tag and digest together on the `FROM` line, for a release at least 7 days old. The hashes come from the tag, never from the new image.

1. Fetch the five files in `upstream.sha256` at the new release tag from github.com/rapid7/metasploit-framework, and write their SHA-256 into `upstream.sha256`.
2. Read the module's check again in the tag's copy, and set `source_sha256` in `allowlist.yaml` to the module's new line. Correct the line to what the check now sends.
3. Build the image. Its self-test holds the image's copies to the tag's hashes, so the build fails when the image differs from the tag.

Then run `scripts/check_repo.py` and `tests/test_metasploit_folder.py`.
