# nuclei, built by Knight

The infra lane's scanner: `nuclei` in `catalog/tools.yaml`, with the profiles `detect` (scan class), `default-logins`
and `kev-verify` (exploit class). This folder builds its image.
The profiles that run it are in `profiles/infra/`.

## How it is built

From source, as `containers/naabu/` and the Web Cache Vulnerability Scanner are, under a trust row of kind `gosumdb`:
- `go.mod` names nuclei's command, `github.com/projectdiscovery/nuclei/v3/cmd/nuclei`, as a tool at v3.11.1. That is
  nuclei's newest release on 2026-12-15, published 2026-08-08.
- `go.sum` pins every module by hash, and the image's one networked step, `go mod download`, checks each module
  against it.
- Every later step runs with no network. The build runs with `GOPROXY=off`.

Why from source:
- The v3.11.1 release binary is `nuclei_3.11.1_linux_amd64.zip`, SHA-256 `ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6`,
  as the release's `nuclei_3.11.1_checksums.txt` says.
- It scanned with Knight's pinned Grype 0.122.1 on 2026-12-15 with 26 fixable Critical or High rows, two of them
  Critical.
- Fifteen are in the Go standard library it was built with, go1.26.5. The builder here, golang 1.27.5 by digest, is
  past every fix (Go 1.26.9 and 1.27.2).
- The builder was naabu's golang 1.27.3 until 2026-12-16, when Knight's pinned Grype, with that day's database, found
  four more standard library rows in it: GO-2026-7037, 7038, 7051 and 7052, each fixed in Go 1.27.5.
- The other eleven are in eight modules nuclei's own `go.mod` pins. `go.mod` here raises each to its first fixed
  version, or past it where another raise needs more. Each row is named by its id in the Go vulnerability database
  or its GitHub Security Advisory (GHSA) id:

| Module | nuclei v3.11.1 pins | First fixed | go.mod requires | Rows |
|---|---|---|---|---|
| github.com/andybalholm/brotli | v1.2.0 | v1.2.7 | v1.2.7 | GO-2026-6888 (Critical) |
| golang.org/x/net | v0.56.0 | v0.64.0 | v0.64.0 | GO-2026-5026, 6603, 6610, 6611, 6612 (Critical), 6617 (each with the standard library), 6860; and since 2026-12-16, 7051 and 7052 (each with the standard library) |
| golang.org/x/crypto | v0.53.0 | v0.56.0 | v0.60.0, which golang.org/x/net v0.64.0 requires | GO-2026-6354, 6355 |
| google.golang.org/grpc | v1.82.1 | v1.83.2 | v1.83.2 | GHSA-2v4p-qf9q-27wj, GHSA-vp52-pcj8-j9qc |
| github.com/klauspost/compress | v1.18.7 | v1.20.2 | v1.20.2 | GHSA-fpmh-frq8-7rj8 |
| github.com/getkin/kin-openapi | v0.144.0 | v0.149.0 | v0.149.0 | GHSA-g8cf-rcjf-c8cf, GHSA-rj39-cv6w-8wv7 |
| github.com/go-git/go-git/v5 | v5.19.1 | v5.19.2 | v5.19.2 | GHSA-hc8v-wwc9-vgxm |
| github.com/go-jose/go-jose/v4 | v4.1.4 | v4.1.6 | v4.1.6 | GHSA-mgcc-cww5-fp2q |

The raise of golang.org/x/net to v0.64.0 moved six more modules, each by the version a raised
module requires: golang.org/x/net v0.64.0 requires golang.org/x/sys v0.50.0, golang.org/x/term v0.48.0 and
golang.org/x/text v0.44.0, and that x/text requires golang.org/x/mod v0.42.0, golang.org/x/sync v0.25.0 and
golang.org/x/tools v0.52.0. golang.org/x/crypto v0.60.0 moved its deprecated openpgp packages to a module of their own,
golang.org/x/crypto/openpgp v0.1.0-deprecated, which go.mod now requires: nuclei's update code imports them through
github.com/google/go-github/v30 (`go mod why`), and the fixed command's `-duc` turns that update check off. `go mod
tidy` also made gopkg.in/yaml.v3, which the screen imports, a requirement of go.mod's own.

The Dockerfile reads the `go.mod` of the nuclei module it downloaded and stops unless it still pins each of these at
the second column's version. So a nuclei bump whose release raised one itself is read again, and that raise is
dropped or moved.

nuclei also pins `github.com/pierrec/lz4/v4` v4.1.23. Its author retracted that version for a data-loss bug in
`Reader.WriteTo`, which is not a security row. Knight keeps nuclei's pin.

To bump nuclei, run these inside the builder image:
1. `go get -tool github.com/projectdiscovery/nuclei/v3/cmd/nuclei@<tag>`.
2. Each raise again.
3. `go mod tidy`.

## The wrapper and the screen

`scan.py` is the image's entrypoint.
- It takes seven flags, each once: `--set`, `--address`, `--target`, `--port`, `--scheme`, `--rate`, `--timeout`.
- It runs one fixed nuclei command with no shell for each template of the one set, from the read-only folder of reviewed
  templates baked in the image, a second apart, since nuclei's rate limiter opens each run with a full second's requests.
- It ends the output with two lines of its own. The first is `knight-summary`: for each template, how many of nuclei's own
  requests drew each status code, or null when not every one is known to have been answered. It takes the counts from
  `-hps` and holds them to the request log `-tlog` writes, so a judge can tell a service that was fixed from one that
  blocked the scan. The second, the last of all, is the count of the call's requests, below.
- The fixed command passes `-duc` (no update check, so nothing is fetched at run time), `-ni` (no interactsh client) and
  `-ud` with the set's folder: nuclei's templates directory for the run, the one place besides the home folder from
  which it opens a helper file such as kev-verify's wordlist without `-lfa`.
- It asks the target by its name, pinned to the address the gate approved: it writes `<address> <target>` to a hosts
  file of its own and hands nuclei that file's path in `HOSTS_PATH`, so the Host header and the TLS name are the
  target's and the connection goes to the approved address. A target given as an IP address is
  asked by that address. The URL keeps the port even at 80 or 443, since nuclei reads a name with no dot and no port as
  a relative path; so kev-verify's raw request, marked unsafe, sends its Host header as the name and its port, where
  nuclei's other requests and Knight's other HTTP tools send the bare name at the scheme's own port.
- It counts what the target left unanswered. nuclei on its own drops a host after 30 errors in a row,
  or after one refused connection, and says nothing. The fixed command passes `-nmhe`, so nuclei never drops the
  target, and `-tlog`, a log of each request it sent, in the wrapper's own folder. The wrapper prints one last line, the
  requests sent and those that got no answer, or null for a log it could not read. Knight files a call with some
  unanswered as done and not whole, and one with none answered, fewer sent than its set holds or no count as
  inconclusive. It reads the first line too: a call whose every known answer was a refusal or a server's error is filed as
  turned away, and one with no known answer as inconclusive (`nuclei_answered` in `src/knight/parse.py`). None ever reads as clean.
- Every request carries `knight-nuclei (authorized security test)` as its User-Agent (`-H`), where nuclei on its own takes the
  name of another browser for each.
- It tells a filter that answers every address but the front page with one page. For `detect` alone,
  whose templates ask for the front page and seven other addresses, the command also passes `-sresp` and `-srd` with a
  folder of the wrapper's own, where nuclei stores each reply, and `-rsr`, which cuts a reply at 2 MB. The wrapper reads
  the folder and removes it after each template, so big pages leave room in `/tmp` and the call goes on.
When every address but the front page got one and the same reply, with a 2xx or a 3xx, and the front page got
  another, the last line says `"one-page":true`. This adds no request, and every reply stays in the container.
- It refuses everything else with one fixed line, so no `-dast`, `-fuzz`, `-code`, `-headless` or other nuclei flag
  reaches nuclei from a call.

The screen, `screen/`, is a Go program the build runs in its builder stage with no network. It reads each template with
`gopkg.in/yaml.v3`, the YAML reader nuclei parses templates with, so the screen and nuclei read the same keys,
and the sets reach the image only once it passes. It fails the build on any of these:
- a set folder other than `detect`, `default-logins` and `kev-verify`, or an empty set;
- a link, or any file in a set but its `.yaml` templates and their wordlists under `helpers/wordlists/`: nuclei loads a
  `.json` template too;
- a template that is not one YAML document of `id`, `info` and `http` alone, which leaves out every `javascript`,
  `code`, `headless`, `file`, `flow`, `workflows`, `self-contained`, `dns`, `tcp`, `network`, `ssl`, `websocket` and
  `whois` block, and `requests`, nuclei's older name for `http`;
- a request key the sets do not use, which leaves out a `fuzzing` section, nuclei's dynamic application security
  testing (DAST) mode;
- a request that follows redirects, a path that does not start at `{{BaseURL}}` or `{{RootURL}}`, or a raw request that
  asks another host, has a line, header or body, that starts with `@`, `{{` or `§`, has a header whose name holds
  `{{`, has a carriage return that ends no line, or names a Host but `{{Hostname}}`: nuclei pastes each value in
  before it reads a line, so a value must never open a line or name a header;
- a path or a raw request that renders anything but the variables nuclei makes from the target and its own payloads,
  so no helper function's output and no value an extractor took from a response;
- a payload that is neither a list nor a wordlist of the set, a payload value that is not one line of text or holds a
  `{{` or `§` marker, or a payload named, in any case, for a variable nuclei makes from the target, such as `BaseURL`
  or `Hostname`: nuclei gives a payload the last word over those variables, so a path that starts at `{{BaseURL}}`
  would ask another host;
- a wordlist the set folder does not hold, or one with `@Host`, `@tls-sni`, a carriage return or a marker in it;
- `@Host` or `@tls-sni` anywhere in a template, in its text or in what its YAML decodes to, in any case: nuclei reads
  those annotations from a raw request after it has rendered it;
- an `!include` directive, which nuclei's preprocessor splices in before it reads the YAML, or a YAML anchor or alias;
- an interactsh address, in any case.

That half says where a request goes. The second half, `screen/effect.go`, says what the template makes the target do
there, and is asked of a template the first half passes. A GET is no promise: CVE-2017-5638 is a plain GET
whose header makes a server run a command. The screen knows three effects, each a closed shape that every request of the
template must fit whole, and each held by the set whose profile is approved for it:

| Effect | The shape | Held by | Approval |
|---|---|---|---|
| looks | a GET or HEAD of a plain address, with plain headers, no body and no payload, that names no action, no secret and no other host | every set | none: `detect` is scan class |
| signs in | a POST of one user name and one password, in fields of those names, from lists of plain words in the template, no more than 16 pairs, to an address whose last step is a sign-in | `default-logins` | exploit class with `credential_use`, and only on its own signed approval, at every autonomy level |
| reads a file | a GET one value or step of which ends in `/etc/passwd` or `win.ini`, on the target itself, with no other path of the server beside it and a matcher for that file's own words; each value of its one list, which holds no more than 400, is put in its place and judged with it | `kev-verify` | exploit class, and only on its own signed approval, at every autonomy level |

Anything else fails the build, in the words of what gave it away: it runs a command, it changes something, it takes a
secret, or the screen cannot tell. It reads the author's id, name, tags and weakness ids (Common Weakness Enumeration, CWE), the request with its
percent signs undone, its headers, body and payload values, and what the matchers look for. Any one of them is enough to
refuse, and the author's word alone lets nothing in. A template that changes something or runs a command has no set here: each
would need a set, a class and a signed approval of its own.

A template takes a secret when it asks for a page that is kept for one: a file or a page of passwords, keys or tokens, such as
`/.env`, a copy or a dump that may hold them, or a page of its own that its author, its matcher or its extractor says holds one.
No set holds such a template until it is decided whether one may. A key looked for in the home page,
which every visitor is sent, is a look, and so are a few pages a word gives away and that hold no secret, such as public keys
(`openPages`).

**No value leaves the container but a version number.** With `-or` no answer's body is in a line, so an extractor's values
(`extracted-results`) are the one way out for a key, a token or a card number, whatever the template calls it. `scan.py` keeps a
value that is a version, such as 8.2.6 (two to four numbers with dots between them, eleven digits at most), and an empty one, and
takes every other out, with their count under `knight-withheld`. An address such as 10.0.0.1 has a version's shape and stays; so
would a telephone number or a social security number written with dots. A key no recorded line has, such as `response`, is taken
out too and counted under `knight-withheld-keys`, so a later nuclei cannot open a second way.

A value of 8 to 10 digits in an address reads as a host written as one number, so a date such as `?day=20261223` is refused.

The screen asks request by request. In `default-logins` a look may follow the sign-in, and whether nuclei keeps the session
between the two has not been seen: if it does, that look is made as the user who signed in.

A page whose own name is install, setup, debug, start, backup or init is a look, unless a query or another action word stands
beside it.

What it cannot do: know what a server does with a plain address. A plain GET that a server answers by changing something,
under a name none of the screen's words is in, reads as a look. So a person still reads each template before it joins a set.

So the JavaScript and code templates are decided out. Each case is a Go test (`screen/main_test.go` and
`screen/effect_test.go`), which the
repo-checks job of CI runs.

## The template sets

Each upstream file is a byte-for-byte copy from https://github.com/projectdiscovery/nuclei-templates at commit
`e7a2f7f0267cc447568b0463bf398a85685e6793`, which the tag v10.5.4 names (2026-12-04).
- Each is named below by its path there and its git blob id, the one GitHub's contents API gave for that commit.
- `git hash-object` gives the same id for the file here, and `tests/test_nuclei_folder.py` holds each row to its file.
- The folder hash, which the binding's `exec_sha256` covers, holds every byte.

| File here | Upstream path | Commit | Git blob id | What it sends |
|---|---|---|---|---|
| `detect/grafana-detect.yaml` | http/exposed-panels/grafana-detect.yaml | e7a2f7f0267cc447568b0463bf398a85685e6793 | 65a1b54421734e8559a5e01c1961bb41637164ae | Two GETs, `/login` and `/graph/login`. It reads the Grafana version from the page. |
| `default-logins/grafana-default-login.yaml` | http/default-logins/grafana/grafana-default-login.yaml | e7a2f7f0267cc447568b0463bf398a85685e6793 | 7d4609d52e4f20ab02ef746df67ea9ed97406561 | One `POST /login` for each of two pairs, admin with prom-operator and admin with admin. A match is a session cookie and "Logged in". |
| `kev-verify/CVE-2021-43798.yaml` | http/cves/2021/CVE-2021-43798.yaml | e7a2f7f0267cc447568b0463bf398a85685e6793 | e899a956dc1dfba977704b699437aa3bdfe2baba | Raw GETs (`unsafe: true`) of `/public/plugins/<plugin>/` and `../` up to `/etc/passwd` (or `windows/win.ini`). It reads a file and changes nothing. One plugin of the wordlist after another, four requests each, at most 50 at once, until the first match (`stop-at-first-match`); at most 1300 requests, though its own `max-request` says 3. Its tags name `kev`. |
| `kev-verify/helpers/wordlists/grafana-plugins.txt` | helpers/wordlists/grafana-plugins.txt | e7a2f7f0267cc447568b0463bf398a85685e6793 | bf0f233231014cd05f72c06ea1866a8885d441e4 | 325 Grafana plugin ids, the payload of the CVE template above |

- **Knight's own templates.** `detect/knight/` holds Knight's six templates for the platforms the agent probe names.
  Each sends only the agent table's rows that name its platform or read
  its version, and a version row reports only a reply of its own product with a non-empty version
(`tests/test_nuclei_templates.py`).
- **The CVE template's wordlist.** That nuclei finds it at run time, from the set's folder, was shown by a run
  of the image.
