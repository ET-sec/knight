# smugglex

The image of the web lane's `smugglex` tool. It runs hahwul's smugglex against one address and one port the gate approved, with four HTTP/1.1 request smuggling checks, and prints smugglex's JSON report. The catalog lists `smugglex` as `current` with one profile, `scan` (`profiles/web/smugglex.scan.yaml`), which is exploit class, carries `data_change`, and runs only on a target the signed scope marks staging, under a signed approval of its own.

## What it holds

| File | Version | Upstream | License |
|------|---------|----------|---------|
| smugglex, the Linux release binary for x86_64 or aarch64 | 0.4.0, released 2026-09-23 | https://github.com/hahwul/smugglex | Massachusetts Institute of Technology (MIT) License |
| `smuggle.py`, Knight's wrapper and the image's entry point | Knight's own | this repository | Apache-2.0 |
| `tlspipe.py`, Knight's https pipe, and `cacert.pem`, the trust list it reads | Knight's own; Mozilla's bundle as `config/authorization/sources.toml` pins it | this repository | Apache-2.0; the bundle's own |

Both stages build from `python:3.15-slim-trixie`, pinned by the digest of its multi-platform index, the base the replay tool and the crawler use. The first stage only unpacks the binary. The image Knight runs has pip, ensurepip and every shell removed, and runs as user 65534.

## How it is held

smugglex signs no release, so `config/supply/trust.yaml` gives `smugglex` a row of kind `none`. Instead:

- `tool.lock` pins both release tarballs by SHA-256 and size.
- `Dockerfile` fetches each by one `ADD --checksum=sha256:` line naming that address and hash. The Docker build refuses a file whose bytes differ.
- `supply.pin_problems` (`_checked_adds`) refuses any other `ADD`, any `RUN` that fetches, and any base not pinned by digest. Every `RUN` runs with `--network=none`.
- Nothing is fetched at run time.

A second place to compare each hash: the `.sha256` file the release publishes beside each tarball.

`smugglex` is on `supply.NO_IDENTITY_EXEMPT`, as `invoke-atomic` is, so `knight tools install` takes the prebuilt binary by its pinned SHA-256 alone. The image scan is still owed.

## The wrapper

`smuggle.py` takes seven flags from the profile, each once: `--address`, `--host-header`, `--port`, `--scheme`, `--rate`, `--max-payloads` and `--timeout`. It refuses anything else, and any value off its form, in one fixed line that quotes no value, before anything runs:

- the address must be an IP address; an IPv6 one goes in brackets in the URL;
- `--host-header` is the call's target and must be a host name or an IP address. The wrapper writes the Host header from it: lower case, no trailing dot, an IPv6 address in brackets, and the port whenever it is not 80;
- the port is 1 to 65535, the scheme is `http`, the rate is 1 to 10000, the payload count is 1 to 78 and the timeout is 1 to 10 seconds.

It then runs one command, with no shell and nothing on standard input:

    /opt/knight/bin/smugglex http://<address>:<port>/ --vhost <host header> --json -c cl-te,te-cl,te-te,cl-edge -t <timeout> -d <delay> --max-payloads <n> --baseline-count 1 --no-color

smugglex 0.4.0 writes `--vhost` into the Host line of every request as it stands and never adds the port (`main.rs`, `scan_one_target`), so the wrapper adds it. Without it, a front end that picks its site by name and port would be probed as another site.

The delay is sized for two of the longest runs smugglex sends with no pause, 28 requests each, so the runs one second can touch carry no more than the scope's rate: 2 x 28 x 1000 / rate milliseconds, rounded up (see the next section for what it paces). No flag that sets a proxy, sends a raw request, runs an exploit mode, adds a header or a cookie, writes or reads a file, changes TLS checks, turns on verbose output, fuzzes or fingerprints is ever passed, and the profile lists each of them in `forbidden_flags`.

smugglex's standard error is dropped, and its standard output is read up to 4 MiB. smugglex exits 1 when a check found something and 0 when none did; on either, with a JSON object on standard output, the wrapper prints it unchanged and exits 0. Anything else prints nothing and exits 2.

## The https pipe

`tlspipe.py` is Knight's own and holds nothing of the tool. It listens on the container's loopback address, opens https to the approved address, checks the certificate for the call's target against `cacert.pem` alone, and copies bytes both ways, unread. A certificate that fails its check ends the call by name with no byte of a request sent. `containers/wcvs/` holds the same file, and a test holds the two equal. **Nothing in this image starts it yet:** the wrapper takes `http` alone until its own https row lands.

## What the scope's rate paces

smugglex sleeps the delay only between two payloads of one check (`scanner.rs` 1277 to 1279 in 0.4.0). These go out with no pause:

- before each check, the one baseline request and, when the attack method is not GET, one method-matched probe;
- payload 0 of each check;
- after a payload that looks suspicious, three confirmation requests, two control requests and three follow-up probes;
- after a check's last payload, when it found nothing, the second-request probe: two sequences of one plant and three follow-ups, eight requests;
- the move from one check to the next, which has no sleep (`main.rs` 819 to 900).

A payload smugglex sleeps before may be followed at once by up to eight probes, and a target chooses how often its replies look suspicious. The runs between the sleeps are not paced. So the longest run with no pause is 9 + 8 + 2 + 9 = 28 requests: a check's last suspicious payload and its eight, the second-request probe, the next check's two head requests, and its payload 0 and its eight. At `--max-payloads 2` every run between two sleeps is that long. The wrapper sizes the delay for two such runs, 2 x 28 x 1000 / rate milliseconds rounded up: the sleeps between the runs one second touches lie inside it, so it touches fewer than rate / 56 + 1 runs, under rate / 2 + 28 requests, and below a rate of 56 the sleep is longer than a second, so no second carries more than the scope's rate, whatever the target answers. At `--max-payloads 1` nothing is paced, and a call is one run of 4 x (2 + 9 + 8) = 76. The harness refuses a smugglex call, before anything starts, when the signed scope's `limits.requests_per_second_per_target` is below that run (`run.smugglex_rate_refusal`), and the wrapper passes `--baseline-count 1` to keep it short.

## The time it may take

Detection is timing based: smugglex sends each request and waits for the reply or the timeout. A call sends at most 4 x (10 + 9 x max_payloads) requests: per check, two head requests, up to max_payloads payloads each with up to eight probes after it, and the eight of the second-request probe. At the profile's caps (78 payloads, a 10 second timeout) a slow target can hold a run past an hour; the wrapper stops smugglex at 3600 seconds with one line and no report, and the profile's `timeout_seconds` is 3660, so Docker's stop never cuts a run the wrapper would let finish. At the defaults (20 payloads, 5 seconds) a clean target takes about 4 x (2 + 20 + 8) = 120 requests.

## What the parser keeps

`parse.smugglex_json_v1` keeps one record per check. The target is the URL as smugglex was given it, and the wrapper always writes the port. A status is kept only when it is an `HTTP/1.0` or `HTTP/1.1` status line with exactly three digits; a timeout, an error or anything else is None. Each record says how the check ended in the closed word `run`, read from smugglex's fixed prefixes alone: `CHECK_FAILED` as the normal status or a diagnostic starting `check_failed:` is `failed`, a diagnostic starting `early_termination:` is `abandoned`, and anything else is `ran`. The text after a prefix is never kept.

The parser's fixtures are `tests/fixtures/smugglex/made-up.json`, made up in smugglex 0.4.0's shape from its source, and `tests/fixtures/smugglex/lab.json`, smugglex 0.4.0's report of the staging lab's weak port, recorded byte for byte from a live run (2026-12-14, `tests/live/test_smuggle_cache_live.py`). That run is older than the port in the Host header, so its payload holds the bare name.

smugglex 0.4.0 names the CL.TE timing probe, a Content-Length shorter than its chunked body, `te-cl`, and its `cl-te` check sends the TE.CL probe; Knight keeps the tool's words, so a CL.TE finding is a `te-cl` record.

## Not run end to end

The gate runs smugglex only on knight-net, and knight-net's lab holds Juice Shop alone, with no staging front end, so no `knight run` of smugglex has run end to end yet. The staging lab, `knight lab up --staging`, runs on the lanes daemon, where a live test can run this image by hand behind the egress guard. The staging refusal, the signed approval and the change log are proven by `policy/gate_staging_test.rego` and `tests/test_changelog.py`, and the record by `tests/test_run.py` with the fake container backend. Still to do, after M3b: a live `knight run` on a knight-net staging front end, which no pull request has yet. The staging mark is the operator's claim, signed with the scope, and not proof the host is staging.

## Bumping a version

Change the address and SHA-256 together on the `ADD` lines and in `tool.lock`, checked against the release's `.sha256` files, for a release at least 7 days old. Check that `--json` still prints the shape `parse.smugglex_json_v1` reads and that no new flag needs a place in `forbidden_flags`. Then run `scripts/check_repo.py`, `tests/test_smugglex.py` and the smugglex tests of `tests/test_parse.py`.
