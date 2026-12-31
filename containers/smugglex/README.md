# smugglex

The image of the web lane's `smugglex` tool. It runs hahwul's smugglex against one address and one port the gate approved, with four HTTP/1.1 request smuggling checks, and prints smugglex's JSON report. The catalog lists `smugglex` as `current` with one profile, `scan` (`profiles/web/smugglex.scan.yaml`), which is exploit class, carries `data_change`, and runs only on a target the signed scope marks staging, under a signed approval of its own.

## What it holds

| File | Version | Upstream | License |
|------|---------|----------|---------|
| smugglex, the Linux release binary for x86_64 or aarch64 | 0.4.0, released 2026-09-23 | https://github.com/hahwul/smugglex | Massachusetts Institute of Technology (MIT) License |
| `smuggle.py`, Knight's wrapper and the image's entry point | Knight's own | this repository | Apache-2.0 |
| `visitor.py`, which looks whether the site's cache keeps the run's pages from its visitors | Knight's own | this repository | Apache-2.0 |
| `tlspipe.py`, Knight's pipe, and `cacert.pem`, the trust list it reads | Knight's own; Mozilla's bundle as `config/authorization/sources.toml` pins it | this repository | Apache-2.0; the bundle's own |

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

`smuggle.py` takes seven flags from the profile, each once: `--address`, `--host-header`, `--port`, `--scheme`, `--every-ms`, `--max-payloads` and `--timeout`. It refuses anything else, and any value off its form, in one fixed line that quotes no value, before anything runs:

- the address must be an IP address; an IPv6 one goes in brackets in the URL;
- `--host-header` is the call's target and must be a host name or an IP address. The wrapper writes the Host header from it: lower case, no trailing dot, an IPv6 address in brackets, and the port whenever it is not the scheme's own, 80 or 443;
- the port is 1 to 65535, the scheme is `http` or `https`, the least time between two requests is 1 to 60000 milliseconds, the payload count is 1 to 78 and the timeout is 1 to 10 seconds.

It then runs smugglex once for each of the checks `cl-te`, `te-cl`, `te-te` and `cl-edge`, in that order and one after another, with no shell and nothing on standard input:

    /opt/knight/bin/smugglex http://127.0.0.1:<the pipe's port>/?knightcb=<the run's word> --vhost <host header> --json -c <check> -t <timeout> -d 0 --max-payloads <n> --baseline-count 1 --no-color

smugglex 0.4.0 prints its report once, at its very end, and handles no signal, so one run of them all that the clock stopped would say nothing of the ones that had ended. Its checks run one after another and share nothing, and it sends nothing before the first, so four runs of one check each send the requests one run of four sends, in the same order (`tests/test_smugglex.py` `test_four_runs_of_one_check_send_the_requests_of_one_run_of_four_in_its_order`).

smugglex 0.4.0 writes `--vhost` into the Host line of every request as it stands and never adds the port (`main.rs`, `scan_one_target`), so the wrapper adds it. Without it, a front end that picks its site by name and port would be probed as another site.

No flag that sets a proxy, sends a raw request, runs an exploit mode, adds a header or a cookie, writes or reads a file, changes TLS checks, turns on verbose output, fuzzes or fingerprints is ever passed, and the profile lists each of them in `forbidden_flags`.

smugglex's standard error is dropped, and its standard output is read up to 4 MiB for the whole call. smugglex exits 1 when a check found something and 0 when none did; on either, with one report of the one check it was asked for, the wrapper keeps the report. It joins the four into one document of smugglex's own shape, the summary counted over the four, prints it and exits 0. Anything else prints nothing and exits 2.

The document holds one key of Knight's own, `knight_run`, when there is something to say of the run: the checks that `ended`, the one the clock `stopped`, the ones `not_run`, and what the https `pipe` met, by check. A call stopped before any check ended prints that key alone.

## The pipe

`tlspipe.py` is Knight's own and holds nothing of the tool. It listens on the container's loopback address, waits, opens http or https to the approved address, over https checks the certificate for the call's target against `cacert.pem` alone, and copies bytes both ways, unread. A certificate that fails its check ends the call by name with no byte of a request sent. `containers/wcvs/` holds the same file, and a test holds the two equal.

The wrapper starts one pipe for each check, so what a pipe counts is that check's alone. When a certificate fails, the wrapper stops smugglex, starts no other check and prints `{"knight_run": {"refused": <the word>, "opened": <the connections whose certificate had passed>}}`, with `dropped`, the count of the checks that had ended before, when there were any, and nothing else; the harness fails the call with that word as its reason (`run.scan_refused`). Each report names the pipe as its target, and the wrapper writes the approved origin in its place, in every text the report holds. A payload that named the pipe would be a request Knight never means, so it ends the call. smugglex always reaches the pipe, and skips a request that is reset, so a check none of whose connections reached the target fails the call: it would read as clean.

What the pipe meets can change what a check judged by, so the document counts it by check and section 7 of the report says it:

| Word | What the pipe counted | What it can change |
|------|-----------------------|--------------------|
| `refused`, `tls_failed`, `second` | a connection it could not make, one whose handshake failed for another reason than the certificate, one that came while another was open | smugglex reads the reset as an error and skips the request, so a check that found nothing tried less than it says |
| `left` | a connection smugglex gave up on before a request was sent, while it was made or during the handshake | smugglex reads a wait that runs out as a sign of a hole, so what a check found may be a slow connection |
| `cut` | a connection the target closed with no TLS close message, as many servers do | it reaches smugglex as an ordinary close, so a reply cut there reads as a whole one |

## The rate

smugglex sleeps its delay only between two payloads of one check (`scanner.rs` 1277 to 1279 in 0.4.0). The baseline and the method-matched probe before a check, its first payload, up to eight probes after a payload that looks suspicious and the eight of its second-request probe go out with no pause, and nothing sleeps from one check to the next: up to 28 requests in a row. So Knight does not use that delay (`-d 0`). The pipe waits `--every-ms` before each dial, and since smugglex opens one connection for each request and one at a time, no two requests leave closer together (`tests/test_smugglex.py` `test_no_two_requests_come_closer_than_the_calls_share_of_the_signed_rate`).

The harness fills the value: 1000 x `per_target` / the signed scope's `limits.requests_per_second_per_target`, rounded up (`run.smugglex_slots`). `per_target` calls of a run may go at one target together, and together they hold the rate. One request a second shared by two calls is one in two seconds for each.

The wait is the same for every request, whatever came before it. smugglex starts its clock before it connects (`http.rs`, `send_request_bytes`) and calls an answer late when it took over 1000 milliseconds and over the larger of three times the baseline and the baseline and 500 milliseconds. A wait that only filled up what was left of a gap would be long for one request and nothing for the next, and make holes out of nothing. With a wait w on all of them, an answer counts as late from 1000 - w, from three times the baseline and 2w, and from the baseline and 500, whichever is most. A back end that waits for the rest of a request waits for seconds, so it is seen at one request a second too; a stall of under two seconds there is not. smugglex's timeout holds the wait as well, so the wrapper adds it, rounded up to whole seconds, and takes the wait off the durations it prints.

## The site's visitors

Knight does what it can so that no broken page of the run is what a visitor gets. Every request smugglex writes a line for carries one random word of the run in the address, `/?knightcb=<word>`. Before the first check the wrapper looks whether the target's cache keeps two such addresses apart (`containers/smugglex/visitor.py`): a cache that keeps the page and does not show it, or one that says nothing and shows by its dates or its text that it gives one copy to both, ends the call (`cache_shared`), and an asking there that gets no answer, or one of another status, ends it as not looked at (`not_looked`), before anything of smugglex's is sent. A site whose cache keeps no copy of the page, or that shows no cache, is tested. After each check, also one that failed, once the site answers new addresses of the run's as before, the wrapper asks for the page as a visitor does, since a look at once could itself meet a hidden piece and leave the broken answer in the cache. A word of the run in the page, or a kept answer with another status, redirect or media type than before, ends the call and names it (`page_left`): the front page then has to be cleared from that cache by hand. A site that does not settle, or gives no page, ends it too (`not_looked`). Each of these fails the call, and its reason names every check that had reported a hole by then.

What an address cannot keep apart: where a hole is there, the piece hidden in one request becomes the start of the next request on a connection the front end shares, whoever sends it. That is what smugglex tests for. At a low rate the piece lies longer: the requests smugglex sends after an attack, which would pick the piece up, leave a fifth of a second apart at five a second and a whole second apart at one, so a stranger's request is likelier to meet it and smugglex likelier to miss the hole. And a cache that says nothing of itself, keeps one page for every address and never writes a date or a new text is not found out. The look sees the one machine that answers, and the one kind of visitor it asks as, one that takes gzip.

## The time it may take

Detection is timing based: smugglex sends each request and waits for the reply or the timeout. A call sends at most 4 x (10 + 9 x max_payloads) requests: per check, two head requests, up to max_payloads payloads each with up to eight probes after it, and the eight of the second-request probe. At the profile's caps (78 payloads, a 10 second timeout) a slow target can hold a run past an hour; the wrapper stops smugglex at 3600 seconds, for all the checks together, and prints the checks that ended, the one it stopped and the ones that never began, and the profile's `timeout_seconds` is 3660, so Docker's stop never cuts a run the wrapper would let finish. At the defaults (20 payloads, 5 seconds) a clean target takes about 4 x (2 + 20 + 8) = 120 requests.

## What the parser keeps

`parse.smugglex_json_v1` keeps one record per check. The target is the approved origin, which the wrapper writes in place of the pipe's, always with the port. A status is kept only when it is an `HTTP/1.0` or `HTTP/1.1` status line with exactly three digits; a timeout, an error or anything else is None. Each record says how the check ended in the closed word `run`, read from smugglex's fixed prefixes alone: `CHECK_FAILED` as the normal status or a diagnostic starting `check_failed:` is `failed`, a diagnostic starting `early_termination:` is `abandoned`, and anything else is `ran`. The text after a prefix is never kept. A check that did not end has no record; the wrapper's word on it goes to the run record's `scan_run` (`parse.smugglex_run`), and section 7 of the report names it, so it never reads as a check that found nothing.

The parser's fixtures are `tests/fixtures/smugglex/made-up.json`, made up in smugglex 0.4.0's shape from its source, and `tests/fixtures/smugglex/lab.json`, smugglex 0.4.0's report of the staging lab's weak port, recorded byte for byte from a live run (2026-12-14, `tests/live/test_smuggle_cache_live.py`). That run is older than the port in the Host header, so its payload holds the bare name.

smugglex 0.4.0 names the CL.TE timing probe, a Content-Length shorter than its chunked body, `te-cl`, and its `cl-te` check sends the TE.CL probe; Knight keeps the tool's words, so a CL.TE finding is a `te-cl` record.

## Where it has run

The gate runs smugglex only on knight-net. `tests/live/test_smuggle_cache_live.py` takes it through `knight run` there in CI's lab-7 job, from the signed approval to the finding, on CI's stand-in for knight-net: the lanes daemon, where the staging lab runs (`knight lab up --staging`). `tests/live/test_smuggle_cache_https_live.py` does the same over https there, with the two certificates that must end a call, and has passed in CI. By hand, on a network with no way out, the built image has run against the lab's https edge (2026-12-29): it found the planted weakness and nothing else, and ended each call on a wrong certificate with nothing sent. Both run in every unit shard on the fake container backend, with the reports recorded in the lab. On a Mac knight-net's lab holds Juice Shop alone, with no staging front end, so no `knight run` of smugglex has run on a Mac yet. The staging refusal, the signed approval and the change log are proven by `policy/gate_staging_test.rego` and `tests/test_changelog.py`. Still to do: a staging front end on a Mac's knight-net. The staging mark is the operator's claim, signed with the scope, and not proof the host is staging.

## Bumping a version

Change the address and SHA-256 together on the `ADD` lines and in `tool.lock`, checked against the release's `.sha256` files, for a release at least 7 days old. Check that its checks still share nothing and send nothing before the first, that `--json` still prints the shape `parse.smugglex_json_v1` reads and that no new flag needs a place in `forbidden_flags`. Then run `scripts/check_repo.py`, `tests/test_smugglex.py` and the smugglex tests of `tests/test_parse.py`.
