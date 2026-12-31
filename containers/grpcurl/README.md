# grpcurl

The image of the web lane's `grpcurl` tool. It asks one gRPC server, at the one address and port the gate approved, what the server says of itself over reflection, the gRPC service that lists a server's own services, and prints one JSON document of its services, their methods and the message types those name. The catalog lists `grpcurl` as `current` with one profile, `list` (`profiles/web/grpcurl.list.yaml`), which is recon class. No method of the server's own is ever called.

## What it holds

| File | Version | Upstream | License |
|------|---------|----------|---------|
| grpcurl, built from source at the commit tagged v1.9.4 for x86_64 or aarch64 | 1.9.4 (commit cf21d4aca5e9b69c06ecfa42d78e9fb942b980e8), published 2026-08-31 | https://github.com/fullstorydev/grpcurl | MIT |
| `describe.py`, Knight's program and the image's entry point | Knight's own | this repository | Apache-2.0 |
| `cacert.pem`, the certificate authorities an https call trusts | the copy of `config/authorization/cacert.pem` | Mozilla's list, as curl publishes it | MPL-2.0 |

The first stage builds grpcurl with Go on `golang:1.27.5-alpine3.24`, naabu's Go builder by the same digest; the image Knight runs builds from `python:3.15-slim-trixie`, the base the wcvs image uses. Both are pinned by the digest of their multi-platform index. The binary is built with `CGO_ENABLED=0`, so it is static on both architectures. The image Knight runs has pip, ensurepip and every shell removed, and runs as user 65534.

## How it is held

grpcurl's Go module is held by hash, so `config/supply/trust.yaml` gives `grpcurl` naabu's row, kind `gosumdb`:

- `go.mod` names grpcurl as a tool at v1.9.4 and raises six modules past the release's own pins: `golang.org/x/net` from v0.58.0 to v0.64.0, `golang.org/x/crypto` from v0.55.0 to v0.60.0, `golang.org/x/sys` from v0.47.0 to v0.50.0, `golang.org/x/text` from v0.41.0 to v0.44.0, `golang.org/x/sync` from v0.22.0 to v0.25.0 and `github.com/go-jose/go-jose/v4` from v4.1.4 to v4.1.6. A scan of an image built with the release's pins found seven flaws with a published fix in modules grpcurl brings along. The binary is therefore one the maker never released and never tested. Every other module stays at the release's own pin.
- `go.sum` pins every module by hash, and `tool.lock` pins grpcurl's own module line from it (`supply.pin_problems`).
- `Dockerfile` runs `go mod download`, the one step that reaches the network, from the Go module proxy alone, which checks each module against `go.sum`. The step after it holds `go.sum` unchanged and runs `go mod verify`. Every later step runs with `--network=none`, and the build runs with `GOPROXY=off`, `-mod=readonly` and `GOTOOLCHAIN=local`.
- A build step stops unless the release's own `go.mod` still pins the six modules at the versions they are raised from, so a grpcurl bump whose release raised them itself is read again and the raise is dropped or moved past the new pin.

## The program

`describe.py` takes seven flags from the profile, each once: `--address`, `--target`, `--port`, `--scheme`, `--rate`, `--seconds` and `--cap`. It refuses anything else, and any value off its form, in one fixed line that quotes no value, before anything runs. The address must be an IP address, so a resolver of gRPC's own (`dns:`, `unix:` and the like) cannot be named in it.

### The command lines

It builds every command line in one place, `command()`, and runs it with no shell and nothing on standard input:

    /usr/local/bin/grpcurl -connect-timeout <s> -max-time <s> -max-msg-sz 4194304 -authority <target>[:<port>] (-plaintext | -cacert /opt/knight/cacert.pem) <address>:<port> (list | describe <symbol>)

grpcurl reads the word after the address as a verb when it is `list` or `describe`, and as a method to call when it is anything else. So the verb is one of those two words, written in the program, and a name goes after `describe` alone. Names come from the server, and each must match the protobuf name grammar, ASCII letters, digits and underscores joined by dots, at most 512 characters, before it stands on a command line: it can be neither a flag nor a method to call. Every flag stands before the address, and grpcurl reads none after it. The profile lists every other flag of grpcurl in `forbidden_flags`.

grpcurl gets a fixed environment, `PATH` and an empty home folder, and nothing of the container's own: Go's gRPC library reads a proxy's address from the environment by itself, and grpcurl the name of a file to write a connection's session keys to.

### The address, the name and the certificate

grpcurl dials the approved address, an IPv6 one in brackets. Its blocking dial hands gRPC the address with the `passthrough` resolver, which looks nothing up, so the target's name is never resolved. The name goes in by `-authority`, with its port unless that is 443 for https or 80 for http, since a front end may pick its service by both: gRPC sends it as the `:authority` of each request and, over https, holds the server's certificate to the name without the port. `-cacert` names the one bundle in the image, and the system's own list is then not read. A certificate that does not hold for the name, or a server that does not agree on HTTP/2 while the connection is set up, ends the run with no document. There is no input that turns the check off.

### What a server can answer

First comes `list`. A server that offers no reflection gives `reflection: absent`, and one that denies it `reflection: refused`. Neither is an empty list of services, which is `reflection: offered` with none. gRPC reads an HTTP answer of 404 as "not implemented" and one of 401 or 403 as a denial, so a web server that speaks no gRPC can give either word too: they say what was answered, and are no proof of a gRPC server.

Then comes `describe` for each service, and for each message type its methods take or return. A message type that only a field names is not asked for; the field's own type says its name. Each service and each message has a state: `read`, `failed` when grpcurl ended in an error for it, `unread` when its text is not the form the program reads, and `not_asked` when a cap or the deadline came first.

### The caps

At most 100 services, 200 methods of one service, 300 message types and 300 fields of one message are kept; at most 4 MiB of grpcurl's output is read in the whole run, and `--seconds` ends it. What was left out is named in `cut`. The process group is killed at the byte cap and at the deadline. grpcurl counts whole seconds and can give up by itself a moment earlier: its own words for that, or gRPC's status `DeadlineExceeded`, put `seconds` in `cut` too, and for the first `list` they end the run as one that got no answer in time.

The program never asks for `-msg-template`, grpcurl's example of a message. It fills in every nested message, so its size is a product of theirs, and a large ordinary API could take the container's memory or the byte cap all answers share.

Two grpcurl processes start at least one second over the scope's rate apart, and `calls` says how many ran. Each opens one connection and sends its reflection requests over it. The server decides how many files one describe must fetch, so one start can send requests with no pause for up to 30 seconds, and each start fetches them again: grpcurl has no switch to slow them, and the program does not claim to hold them to the rate.

### What it prints

One JSON document on standard output, and the exit code 0. `certificate` is `checked` for https and `none` for http. A run that got no answer to the first question prints one fixed line on standard error and exits 2; nothing of grpcurl's own standard error is printed. `parse.grpcurl_list_v1` reads the document, holds every name to the same grammar and every count to the same caps.

## Not yet

The unit tests (`tests/test_grpcurl.py`) run the program against a stand-in for grpcurl whose text was written by hand from grpcurl's source. The live test (`tests/live/test_grpcurl_live.py`) runs the real one against the practice lab's gRPC service, which holds one of everything the program reads, and a comment of its own with `*/ rpc Extra(` in it that must not become a method in the record. What neither shows:

- No slow server is in the lab. The words by which the program knows that grpcurl gave up by itself are read from its source.
- A closed port should read as a target that did not answer in time, since grpcurl dials on until its limit; that too is read from its source.
- The lab's service is Python's gRPC library. A server built on another one may order or word its descriptors in a way the program has not met, and a text it cannot read is recorded as `unread`.
- Over https the live test trusts the lab's own authority: on the lab's network alone, a call reads the bundle with that authority added, mounted in the place of the image's own. No test asks a server that has a public certificate.

## Bumping a version

For a release at least 7 days old, inside the builder image named on the first `FROM` line of the `Dockerfile`, in this folder, run `go get -tool github.com/fullstorydev/grpcurl/cmd/grpcurl@<tag>` and then `go mod tidy`, and commit `go.mod` and `go.sum`. Read the release's own `go.mod` for the six raised modules: drop a raise the release now makes itself, and give the build step that reads those pins, and this page, the new versions. Then edit `tool.lock`: the module's `version` and `h1` hash as the new `go.sum` line has them, the tool's `version` and the `released` date. Set the version in the `Dockerfile`'s build line and in the profile. Read `cmd/grpcurl/grpcurl.go` again: that the words after the address still mean what is said above, that the errors the program knows still start as they did, and that no new flag needs a place in `forbidden_flags`. Then run `scripts/check_repo.py`, `tests/test_grpcurl.py` and the gRPC tests of `tests/injection/test_injection.py`.
