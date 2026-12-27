# wcvs

The image of the web lane's `web-cache-vulnerability-scanner` tool. It runs Hackmanit's Web Cache Vulnerability Scanner (WCVS) against one address and one port the gate approved, through a proxy of Knight's that forwards only requests it parsed, and prints WCVS's JSON report. The catalog lists `web-cache-vulnerability-scanner` as `current` with one profile, `scan` (`profiles/web/web-cache-vulnerability-scanner.scan.yaml`), which is exploit class, carries `data_change`, and runs only on a target the signed scope marks staging, under a signed approval of its own.

## What it holds

| File | Version | Upstream | License |
|------|---------|----------|---------|
| wcvs, built from source at the commit tagged 2.0.0 for x86_64 or aarch64 | 2.0.0 (module version v0.0.0-20250824140513-dcbff2215b7a), published 2025-08-24 | https://github.com/Hackmanit/Web-Cache-Vulnerability-Scanner | Apache-2.0 |
| `cache.py`, Knight's wrapper, proxy and the image's entry point | Knight's own | this repository | Apache-2.0 |
| `tlspipe.py`, Knight's https pipe, and `cacert.pem`, the trust list it reads | Knight's own; Mozilla's bundle as `config/authorization/sources.toml` pins it | this repository | Apache-2.0; the bundle's own |

The first stage builds WCVS with Go on `golang:1.27.5-alpine3.24`, naabu's Go builder by the same digest; the image Knight runs builds from `python:3.15-slim-trixie`, the base smugglex and the replay tool use. Both are pinned by the digest of their multi-platform index. The binary is built with `CGO_ENABLED=0`, so it is static on both architectures. The image Knight runs has pip, ensurepip and every shell removed, and runs as user 65534. WCVS's wordlists are compiled into the binary, so nothing is fetched at run time.

## How it is held

WCVS signs no release. Knight builds it from source as it builds naabu, so `config/supply/trust.yaml` gives `web-cache-vulnerability-scanner` naabu's row, kind `gosumdb`:

- `go.mod` names WCVS as a tool at the commit tagged 2.0.0. The tag has no v, so the Go module proxy names that commit `v0.0.0-20250824140513-dcbff2215b7a`. It raises `golang.org/x/net` from v0.43.0 to v0.64.0, `golang.org/x/text` from v0.28.0 to v0.44.0 and `github.com/klauspost/compress` from v1.18.0 to v1.20.2, past the release's own pins, each of which carries a fixable High advisory.
- `go.sum` pins every module by hash, and `tool.lock` pins WCVS's own module line from it (`supply.pin_problems`, `_modules`).
- `Dockerfile` runs `go mod download`, the one step that reaches the network, from the Go module proxy alone (`GOPROXY=https://proxy.golang.org`, so nothing falls back to a fetch from a module's own host), which checks each module against `go.sum`. The step after it holds `go.sum` unchanged, by `cmp` against the copy kept before the download, and runs `go mod verify`. Every later step runs with `--network=none`, and the build runs with `GOPROXY=off`, `-mod=readonly` and `GOTOOLCHAIN=local`. `supply.pin_problems` refuses the folder unless `go mod download` is its one Go step with the network, `go.sum` is kept before it and held across it, the download's stage holds only the lines a Go build needs before it, with one `ENV` line that sets `GOFLAGS=-mod=readonly`, `GOTOOLCHAIN=local` and that proxy, nothing after it sets Go's module settings, and every other `RUN` runs with `--network=none` or installs Alpine packages pinned by version (`_go_runs`). It does not read the build line's own settings: the sealed network is what keeps the build offline.
- A build step stops unless the release's own `go.mod` still pins the three modules at v0.43.0, v0.28.0 and v1.18.0, so a WCVS bump whose release raised them itself is read again and the raise is dropped.

The Go checksum database key the row pins is not used yet, as for naabu. From 2026-12-10 until it was built from source, WCVS was on `supply.NO_IDENTITY_EXEMPT` and installed its prebuilt release binary by SHA-256 alone; it is off that list now. A scan by hand on 2026-12-13 found no fixable Critical or High; `knight tools scan` on a consented install is still owed.

## The wrapper

`cache.py` takes six flags from the profile, each once: `--address`, `--target`, `--port`, `--scheme`, `--rate` and `--timeout`. It refuses anything else, and any value off its form, in one fixed line that quotes no value, before anything runs:

- the address must be an IP address, an IPv6 one written without brackets;
- the target must be a host name, which the wrapper writes in lower case, or an IP address;
- the port is 1 to 65535, the scheme is `http`, the rate is 1 to 10000 and the timeout is 1 to 30 seconds.

### The cache key check

WCVS judges a poisoning by a second, ordinary request that gets the changed reply back from the cache. If the cache does not key the buster WCVS adds, every probe lands on the entry real users get. So before any probe the wrapper proves the cache keys the `knightcb` query parameter. It draws two random values, A and B, for the run, and sends three GET requests for `/` to the approved address at the scope's rate:

1. `/?knightcb=A` must be a miss;
2. `/?knightcb=A` again, `KEY_GAP` (2) seconds later, must be a hit;
3. `/?knightcb=B` must be a miss.

Each is read from a cache header WCVS itself reads (`x-cache`, `cf-cache-status`, `cache-status` and the rest of its list), as a value holding `hit` or `cached`, or from `age`. When any of the three does not hold, WCVS never runs and the call ends with the one line `not tested: no isolating cache key`.

### The run

Then it starts its proxy on 127.0.0.1 and runs one command, with no shell and nothing on standard input:

    /opt/knight/bin/wcvs -u http://<target>:<port>/ -cb knightcb -ot deception,cookies,css,forwarding,dos,headers,parameters,fatget,cloaking,pollution,encoding -r 0 -rr <rate> -t 1 -to <timeout> -gr -gp /tmp/out/ -nc -ns -up -purl http://127.0.0.1:<proxy port>

Request smuggling and response splitting are left out: WCVS's smuggling test dials the target on its own, past any proxy, and smugglex covers it. No header, cookie, parameter, body, wordlist, crawl, recursion or file of the caller's is ever passed, and the profile lists those flags in `forbidden_flags`.

### The proxy

Every request WCVS sends goes through the proxy. It takes only a `CONNECT` to the call's target and port, then reads one request a tunnel. It refuses, and closes the tunnel on, any request it does not parse: a method other than GET, HEAD or POST, a `Transfer-Encoding` header, more than one `Content-Length` or one off its form, a bare line feed or carriage return, a head over 32 KiB, a folded or malformed header, a control byte in a value, anything but exactly one `Host` header, its name in any case, whose value is the call's authority (`<target>:<port>`) byte for byte, a path other than `/` before its query, or a byte past the request's body. The path rule: the key check proves the cache keys `knightcb` on `/` alone, so the proxy forwards no other path, and WCVS's CSS poisoning and cache deception techniques, which ask for others, are refused under `path`. A request it takes it writes out again line by line, with `Connection: close` and exactly `Content-Length` body bytes, and sends it to the approved address and port alone, paced at the scope's rate.

The proxy reads the status of each reply and nothing else of it: a 429, a 502, a 503 or a 504 counts under `upstream_failed` too, and the key `target` holds how many requests the target refused, by status, and whether that was every answer it gave. A target that refuses everything from the start seldom comes that far: the key check needs a miss and a hit first.

 The key check proved the cache keys `knightcb` for requests with the call's own `Host`; a request with another one may reach another virtual host or another cache key, which the check never proved. fasthttp 1.65.0, which WCVS 2.0.0 sends with, writes `Host` from the URL's host and port as it parsed them, port 80 included, so the call's authority is the one value WCVS's ordinary requests carry. WCVS's forwarding technique puts other values there (the authority with `:31337`, `:@31337` or ` 31337` after it, or a random label before or after it), and its duplicate header checks add a second `Host`, spelled `Host` or `hOsT`, before or after the real one. The proxy refuses all of those under the reason `host`, so those checks of WCVS's test nothing on this lane, and the count of them reaches the records.

It holds every request to the buster: a request whose `knightcb` has the form WCVS writes, `cb` and twelve digits, keeps it, but for one that only a semicolon sets apart, as in `?a=1;knightcb=...`, which some caches read as part of `a`: that request gets the run's own as a parameter of its own beside it; a `knightcb` of any other form or spelling is refused; a request with none gets the one `knightcb` this run drew from `secrets` when the proxy started, which differs from A and B. So every probe of a run reads and writes a cache entry no real user's request reaches. Probes that WCVS sends with no buster of their own share that one entry within the run, so a later one can read an earlier one's poison: a possible false positive inside the run, and nothing outside it. On a cache that does not key the query string the key check fails and nothing is tested.

### What it prints

The exit code and what was tested come from WCVS's report and the proxy's counts, never from WCVS's exit status. WCVS writes its report when it starts, with the duration `Not finished yet`, and again when it ends, and exits 1 on a fatal error. The wrapper takes the one report in `/tmp/out/` only when its duration is one Go writes for a finished scan, it names exactly the call's URL, WCVS found the `knightcb` buster, the proxy forwarded at least one request and the target answered at least one of them. Then it prints the report on standard output with one key put first, `knight_proxy`, which holds the proxy's forwarded count, every request it sent on, the count of those the target did not answer (`upstream_failed`) and its refused count under every reason, prints one line of the proxy's counts on standard error, and exits 0. A report that already holds `knight_proxy` is refused. Anything else prints nothing on standard output, the counts and one fixed line on standard error, and exits 2. `parse.wcvs_json_v1` reads the report, and each record it gives keeps `proxy_forwarded`, `proxy_upstream_failed` and `proxy_refused`, so a technique that found nothing is read beside how many requests the proxy refused, and why.

## The https pipe

`tlspipe.py` is Knight's own and holds nothing of the tool. It listens on the container's loopback address, opens https to the approved address, checks the certificate for the call's target against `cacert.pem` alone, and copies bytes both ways, unread. A certificate that fails its check ends the call by name with no byte of a request sent. `containers/smugglex/` holds the same file, and a test holds the two equal. **Nothing in this image starts it yet:** the wrapper takes `http` alone until its own https row lands.

## The time it may take

WCVS sends about 19000 requests to a target that keys on `knightcb`, one at a time at the scope's rate: at 10 a second that is over half an hour. The wrapper stops WCVS 7200 seconds after starting it, and the profile's `timeout_seconds` is 7260, so Docker's stop cuts no run the wrapper would let finish while the start and the key check before WCVS take under a minute. The key check's three requests are each waited on for up to `timeout` seconds, so on a slow target they can take longer.

## Not yet

Built from source and scanned by hand on 2026-12-13, before `compress` was raised, with Knight's pinned Grype 0.122.1: no fixable Critical or High. It ran against the staging lab twice, by hand behind the egress guard (two live runs, 2026-12-14, `tests/live/test_smuggle_cache_live.py`), and each time passed its key check and found the planted unkeyed header. Still to do: `knight tools scan` on the image a consented install builds. The parser's fixtures are `tests/fixtures/wcvs/made-up.json`, made up in WCVS's report shape from its 2.0.0 source, and `tests/fixtures/wcvs/lab.json`, a live run's report, recorded byte for byte with this wrapper.

The gate runs the tool only on knight-net, and knight-net's lab holds Juice Shop alone, with no staging front end, so no `knight run` of the tool has run end to end yet. The staging lab, `knight lab up --staging`, runs on the lanes daemon, where a live test can run this image by hand behind the egress guard. The staging refusal, the signed approval and the change log are proven by `policy/gate_staging_test.rego` and `tests/test_changelog.py`, and the record by `tests/test_run.py` with the fake container backend. Still to do, after M3b: a live `knight run` on a knight-net staging front end, which no pull request has yet.

The key check proves isolation for the path `/` alone, and the proxy forwards no other path. It reads the cache headers the target writes, so a target that lies about its cache can pass it, which harms only that target. The staging mark is the operator's claim, signed with the scope, and not proof the host is staging.

## Bumping a version

For a release at least 7 days old, inside the builder image named on the first `FROM` line of the `Dockerfile`, in this folder, run `go get -tool github.com/Hackmanit/Web-Cache-Vulnerability-Scanner@<tag>` and then `go mod tidy`, and commit `go.mod` and `go.sum`. Then edit `tool.lock`: the module's `version` and `h1` hash as the new `go.sum` line has them, the tool's `version` and the `released` date. Read the build step that checks the release's own pins again. Check that the report still has the shape `parse.wcvs_json_v1` reads, that the cache headers WCVS reads still match `INDICATORS`, that the buster WCVS writes still matches `WELL_FORMED`, and that no new flag or technique needs a place in `forbidden_flags` or out of `TECHNIQUES`. Then run `scripts/check_repo.py`, `tests/test_wcvs.py` and the wcvs tests of `tests/test_parse.py`.
