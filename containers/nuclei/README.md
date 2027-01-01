# nuclei, built by Knight

The infra lane's scanner: `nuclei` in `catalog/tools.yaml`. This folder builds its image, which holds five sets of
templates from its makers' release, each run by the profile of its name in `profiles/infra/`: `detect` (scan class), some 4,300
that Knight's screen takes for a plain look, and six of Knight's own; `default-logins` (exploit class), 25 that try a product's
default password; `file-read` (exploit class), 255 that read a system file as proof of a hole; and `kev-verify` (exploit class), one
template of `file-read` alone, CVE-2021-43798's, for whoever asks for that one hole; and `services` (scan class), 215 that greet a service
which speaks no web request, such as a mail server, a file server or a database, and look at what it says.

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

`scan.py` is the image's entrypoint. Its first lines say in full what it does and why; in short:
- It takes ten flags, each once: `--set`, `--checks`, `--sum`, `--address`, `--target`, `--port`, `--scheme`, `--rate`,
  `--timeout` and `--wall`, and refuses everything else with one fixed line, so no `-dast`, `-fuzz`, `-code`, `-headless` or
  other nuclei flag reaches nuclei from a call.
- It picks the call's templates from `templates.lock` by their severity, or by their ids when the call lists some, works out the sum that names the pick and refuses a call
  whose `--sum` is another. It copies the picked files, each held to its SHA-256, and starts nuclei once over them all, with no
  shell. Templates that follow redirects run in a start of their own for each number of redirects. One that would follow a redirect to
  any host runs with `-fhr` and `-mr`, which hold it to the target's own host and port.
- It keeps the signed rate request by request: one request a turn (`-rl 1`, `-rld`), where nuclei's own limiter opens each second
  with that second's whole number. nuclei does not count a redirect, so a turn is longer by the redirects a request may follow.
- It reads nuclei's request log while nuclei writes it. After 20 requests in a row with no answer, or 30 seconds before the call's
  time is over, it stops nuclei, keeps every match and names each template it never reached. nuclei itself would drop a silent
  host and say nothing, so the command passes `-nmhe`. A site that sends every address on to https, where the call may not go, reads as
  silent in that log, so `scan.py` first asks an http target's front page itself, once for each such row, and goes on when it answers.
- It has nuclei store each reply (`-sresp`, cut at 2 MB by `-rsr`), counts its status, keeps a hash of the page, and removes the
  file once nuclei is at the next template. So it can tell a target that refused everything, and one page given for every address but
  the front page. Every reply stays in the container.
- It runs `services` apart: nuclei keeps no rate for a connection, so the script starts it once for each check and waits before each start as
  long as the connections that check may open take. A call runs the checks whose line names its port, or none, and the sum covers that pick.
- It asks the target by its name, pinned to the address the gate approved, by a hosts file of its own (`HOSTS_PATH`). The URL
  keeps the port even at 80 or 443, since nuclei reads a name with no dot and no port as
  a relative path; so a raw request marked unsafe, which no template here is, would send its Host header as the name and its port, where
  nuclei's other requests and Knight's other HTTP tools send the bare name at the scheme's own port.
- The fixed command passes `-duc` (no update check, so nothing is fetched at run time), `-ni` (no interactsh client), `-dc` (no
  request shared by several templates) and `-ud` with the set's folder: nuclei's templates directory for the run, the one place besides
  the home folder from which it opens a helper file such as a wordlist without `-lfa`.
- Every request carries `knight-nuclei (authorized security test)` as its User-Agent (`-H`), where nuclei on its own takes the
  name of another browser for each.

The screen, `screen/`, is a Go program the build runs in its builder stage with no network. It reads each template with
`gopkg.in/yaml.v3`, the YAML reader nuclei parses templates with, so the screen and nuclei read the same keys,
and the sets reach the image only once it passes. It fails the build on any of these:
- a set folder other than `detect`, `default-logins`, `file-read`, `kev-verify` and `services`, or an empty set;
- a link, or any file in a set but its `.yaml` templates and their wordlists under `helpers/wordlists/` and `helpers/wordpress/plugins/`: nuclei loads a
  `.json` template too;
- a template that is not one YAML document of `id`, `info`, `flow` and `http` (`tcp` in `services`, below) alone, which leaves out every `javascript`,
  `code`, `headless`, `file`, `workflows`, `self-contained`, `dns`, `tcp`, `network`, `ssl`, `websocket` and
  `whois` block, and `requests`, nuclei's older name for `http`;
- a `flow` that does more than name each of the template's own requests once, joined by `&&` and `||`: nuclei runs a flow as
  JavaScript, so anything else in one is a program;
- a request key the sets do not use, which leaves out a `fuzzing` section, nuclei's dynamic application security
  testing (DAST) mode;
- a request that follows more than ten redirects, one that would follow them to any host beside one that follows others or none (the wrapper holds
  the first kind to the target's own host, and every request of a start alike), a path that does not start at `{{BaseURL}}` or
  `{{RootURL}}`, right behind which only `/`, `?` or a list whose every value starts with `/` may stand, or a raw request that
  asks another host, has a line, header or body, that starts with `@`, `{{` or `§`, has a header whose name holds
  `{{`, has a carriage return that ends no line, or names a Host but `{{Hostname}}`: nuclei pastes each value in
  before it reads a line, so a value must never open a line or name a header;
- a header beside a path whose name is not plain or is Host, or that holds a line break;
- a path, a header or a raw request that renders anything but the variables nuclei makes from the target and its own payloads,
  so no helper function's output and no value an extractor took from a response;
- a payload that is neither a list nor a wordlist of the set, a payload value that is not one line of text or holds a
  `{{` or `§` marker, or a payload named, in any case, for a variable nuclei makes from the target, such as `BaseURL`
  or `Hostname`: nuclei gives a payload the last word over those variables, so a path that starts at `{{BaseURL}}`
  would ask another host (a list called `path`, in small letters, is none of them);
- an extractor named for one of those variables: nuclei leaves some of them empty, and would put the value taken from an answer there;
- a wordlist the set folder does not hold, or one with `@Host`, `@tls-sni`, a carriage return or a marker in it;
- `@Host` or `@tls-sni` anywhere in a template, in its text or in what its YAML decodes to, in any case: nuclei reads
  those annotations from a raw request after it has rendered it;
- an `!include` directive, which nuclei's preprocessor splices in before it reads the YAML, or a YAML anchor or alias;
- an interactsh address, in any case; a look for the header an interactsh server sends is none.

**The `services` set** has rules of its own (`screen/service.go`), since no list of words tells bytes that ask for a name from bytes that set
a dial. A template there is one `tcp` block. It asks the target at the call's own port, in the open or inside TLS, and everything it sends in one
connection is nothing at all or one of 63 sequences of bytes a person has read against the protocol they speak (`greetings`). A sign-in, a
session, a query, a file, a setting and a request to a third host are in none of them. PostgreSQL's
greeting begins a sign-in as a made-up user, sends no password and stops there. `rtl-tcp-server-detect`, which calls itself a
detection, is out because it retunes a radio, and
`lantronix-xport-unauth` because it opens the setup menu of a serial gateway. Nor may a matcher open connections of its own (`jarm`). Its author's word for a secret counts as in
`detect`, but for a check that sends nothing: what a service says to every caller is no secret. The makers' 38 certificate checks are in no
set: for each certificate nuclei reads, its client asks the address the certificate itself names whether it was withdrawn, and no option
stops that, so a target could choose a host for the container to call.

That half says where a request goes. The second half, `screen/effect.go`, says what the template makes the target do
there, and is asked of a template the first half passes. A GET is no promise: CVE-2017-5638 is a plain GET
whose header makes a server run a command. The screen knows three effects, each a closed shape that every request of the
template must fit whole. `detect` holds the first alone, and each of the two other sets one more; a template in a set that is not approved for it is named as
what it is and refused:

| Effect | The shape | Held by | Approval |
|---|---|---|---|
| looks | a GET or HEAD of a plain address, with plain headers and no body, that names no action, no secret and no other host; each value of a list in the address, which holds no more than 200, is put in its place and judged with it | every set | none: `detect` is scan class |
| signs in | a POST of one user name and one password, in fields of those names, from lists of plain words in the template, no more than 16 pairs, to an address whose last step is a sign-in | `default-logins` | exploit class with `credential_use`, and a signed approval at every autonomy level |
| reads a file | a GET one value or step of which ends in `/etc/passwd` or `win.ini`, on the target itself, with no other path of the server beside it and a matcher for that file's own words; each value of its one list, which holds no more than 400, is put in its place and judged with it | `file-read`, `kev-verify` | exploit class, and a signed approval at every autonomy level |

Anything else fails the build, in the words of what gave it away: it runs a command, it changes something, it takes a
secret, or the screen cannot tell. It reads the author's id, name, tags and weakness ids (Common Weakness Enumeration, CWE), the request with its
percent signs undone, its headers, body and payload values, and what the matchers look for. Any one of them is enough to
refuse, and the author's word alone lets nothing in, but for a visit. A visit is a plain GET, HEAD or OPTIONS, with plain headers and nothing more,
of the front page, of a WordPress plugin's readme, or of one of some 150 whole addresses a person has read (`visited`): what it does to a target
is known, so in `detect` neither the author's word for the hole nor what a matcher waits for speaks against it. What its page may hold is asked
all the same. A sign-in or a file read runs on a signature, and none of the forms read for looks, a `flow`, headers beside a path or a list
right behind the target's name, may stand in one. A template that changes something or runs a command has no set here: each
would need a set, a class and a signed approval of its own.

A template takes a secret when it asks for a page that is kept for one: a file or a page of passwords, keys or tokens, such as
`/.env`, a copy or a dump that may hold them, or a page of its own that its author, its matcher or its extractor says holds one.
No set holds such a template until it is decided whether one may. A key looked for in the home page,
which every visitor is sent, is a look, and so are a few pages a word gives away and that hold no secret, such as public keys
(`openPages`).

A plain read can bring home a secret, or data of people, that its address does not name, and the `detect` set runs on no signature. So a
template whose every request looks is refused as well when:

- its author speaks of a secret or of data of people, in the title, the description or the impact ("sensitive information" counts);
- its matcher waits for a file to be handed over, such as an attachment or a zip archive;
- its address asks for an export, a download, a backup, a dump, a log, a list of users, a debugger's page or the containers a server runs (a folder called backup is a look, since its page lists names);
- its matcher waits for the page on which a server's script language prints all its settings (`phpinfo`), or for a key's name in a settings file;
- it is one of some 110 that a person read and found to do so, such as a database client's saved connections (`holdsSecret`).

One more changes something without a word that says so: it opens a session as guest (`opensSession`).

Twenty-five whose author names a secret and whose page holds none, such as the sign-in page of a password safe, are let in by id
(`noSecret`). The rules go by words, and no person has read every template, so one may still be missed.

**No value leaves the container but a version number.** With `-or` no answer's body is in a line, so an extractor's values
(`extracted-results`) are the one way out for a key, a token or a card number, whatever the template calls it. `scan.py` keeps a
value that is a version, such as 8.2.6 (two to four numbers with dots between them, eleven digits at most), and an empty one, and
takes every other out, with their count under `knight-withheld`. An address such as 10.0.0.1 has a version's shape and stays; so
would a telephone number or a social security number written with dots. A key no recorded line has, such as `response`, is taken
out too and counted under `knight-withheld-keys`, so a later nuclei cannot open a second way.

A value of 8 to 10 digits in an address reads as a host written as one number, so a date such as `?day=20261223` is refused.

A page whose own name is install, setup, debug, start, backup, init, register, registration or signup is a look, unless a query or another
action word stands beside it. What stands behind a `#` in an address stays with the one who asks, and is judged as if it were sent. The name of the
page to go back to after a sign-in (`next`, `return`, `redirect`) may stand in an address when it names a page of the site itself. An address that sends a
key of the template's own, one whose answer may have no end (`/sse`), and a range of bytes other than a page's first ones are refused: a
range that ends past every number a server holds has stopped servers.

What it cannot do: know what a server does with a plain address. A plain GET that a server answers by changing something,
under a name none of the screen's words is in, reads as a look. No person has read all the templates here: the screen judged each.

So the JavaScript and code templates are decided out. Each case is a Go test (`screen/main_test.go` and
`screen/effect_test.go`), which the
repo-checks job of CI runs.

## The list of templates

`templates.lock` names every template of the image, one a line: its set, its path, the SHA-256 of its bytes, its id, severity, CVE
and CWE ids, the most requests it sends and redirects one of them follows, the product it names and the names of its matchers. A
template with a flow may end early, so its line gives the fewest requests too, as in `1-3`; a line of `services` counts connections and ends with the ports its template names, in whose place the script writes the call's own in the copy nuclei is handed. `held-` before the redirects marks one
the wrapper holds to the target's own host. This
folder holds none of the makers' templates but that list.
- The build takes https://github.com/projectdiscovery/nuclei-templates v10.5.0 (2026-10-05), commit
  `f8b8b8dcd70d93826c3767e1829ef8243af9f03b`, as a Go module: `go.mod` names it and `go.sum` pins it by hash, so it comes by the one
  checked download. Releases 10.5.1 to 10.5.5 were not served by the Go module proxy on 2026-12-29. `screen lay` copies the
  listed files alone and stops at one whose bytes, or whose words of itself, are not its line's. The screen then judges the whole. The
  makers' license (MIT) goes into the image as `/opt/knight/templates.LICENSE.md`.
- `src/knight/nuclei_rows.py` is a copy of the lines, from which Knight works out what a call picks. `tests/test_nuclei_list.py`
  holds the two equal.
- **A new release.** Unpack it, run `go run ./screen list <release> templates > rows` here, with the folder that `go list -m -f '{{.Dir}}'` gives, then
  `python scripts/make_nuclei_list.py rows`, and move its version in `go.mod` and `go.sum`. Read what changed in the list
  before it is committed.
- **Knight's own templates.** `templates/detect/knight/` holds Knight's six templates for the platforms the agent probe names.
  Each sends only the agent table's rows that name its platform or read
  its version, and a version row reports only a reply of its own product with a non-empty version
  (`tests/test_nuclei_templates.py`). They stand in the list as the others do.
