# ffuf for the web lane, built by Knight: Fuzz Faster U Fool at the commit it tagged v2.3.0, and Knight's wrapper
# guess.py, which proves a site's answers can be told apart, hands ffuf one of the word lists below, is the proxy every
# request of ffuf goes through, and prints one document of its own. Upstream: https://github.com/ffuf/ffuf (MIT).
#
# Built from source, as containers/wcvs/ builds its scanner. ffuf's own go.mod pins old modules, and go.mod here raises
# those the step that checks the release's pins names, past what the release pins. go.mod names ffuf as a
# tool at v2.3.0; go.sum pins every module by hash, and the download checks each against go.sum (config/supply/trust.yaml,
# kind gosumdb; the Go checksum database key it pins waits for a later release). The download is the one step that
# reaches the network; every later step runs with --network=none, and the build runs with GOPROXY=off, -mod=readonly
# and GOTOOLCHAIN=local, so it uses nothing go.sum does not list and fetches no other toolchain. Bump ffuf with
# `go get -tool github.com/ffuf/ffuf/v2@<tag>` then `go mod tidy`, inside the builder image below, and read the step
# that checks the release's pins.
#
# Both bases are pinned by the digest of their multi-platform index, so this builds on arm64 and amd64. The Go builder
# is naabu's, by the same digest.
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS build
WORKDIR /src
COPY go.mod go.sum ./
# The committed go.sum, kept aside so the step after the download can hold the image's go.sum to it.
COPY go.sum /knight/go.sum
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org
# The one step that reaches the network: every module go.mod names, each checked against go.sum, from the Go module
# proxy alone, so nothing falls back to a fetch from a module's own host. The step after it holds go.sum unchanged and
# checks every downloaded module against it, so the build reads exactly the committed sums (supply.pin_problems holds a
# gosumdb folder to this shape: supply._go_runs).
RUN go mod download
RUN --network=none cmp go.sum /knight/go.sum && go mod verify
# The release's own go.mod still requires each raised module at the pin go.mod raises, or the build stops: an ffuf bump
# whose release raised them itself is read again, and the raise is dropped or moved past the new pin
# (tests/test_ffuf.py test_the_build_stops_once_the_release_pins_the_raised_versions_itself).
RUN --network=none up="$(go list -m -f '{{.Dir}}' github.com/ffuf/ffuf/v2)/go.mod" && test "$(grep -cE '^[[:space:]]+github\.com/andybalholm/brotli v1\.0\.5( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+golang\.org/x/net v0\.7\.0( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+golang\.org/x/sys v0\.5\.0( |$)' "$up")" -eq 1
RUN --network=none GOPROXY=off go build -trimpath -ldflags='-s -w' -o /out/ffuf github.com/ffuf/ffuf/v2

# The image Knight runs: the same base, standard library only, so nothing is installed. pip, ensurepip and every shell
# are removed, and the build fails if pip or ensurepip is left. The cleanup runs after the binary is copied in, so it
# is the last step that changes the base (scripts/check_repo.py check_python_cleanup).
FROM python:3.15-slim-trixie@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
COPY --from=build /out/ffuf /usr/local/bin/ffuf
# The trust list an https call checks the target's certificate against: Mozilla's bundle, config/authorization/cacert.pem
# byte for byte, made read only and checked against the SHA-256 trust.PINNED names before anything else, so the build
# fails on any other file (scripts/check_repo.py check_tool_trust). It is copied with no mode, as that check asks.
COPY cacert.pem /opt/knight/cacert.pem
RUN --network=none chmod 0444 /opt/knight/cacert.pem && echo "796f1389bfea13c0ed78f663b765baaff54a508e5483786bd6ece73c5e3e3cbe  /opt/knight/cacert.pem" | /usr/bin/sha256sum -c - && std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" && python -m compileall -q "$std" && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
# A fixed mode whatever the builder's umask: read and run, never written, by any user. The folder a COPY makes gets the
# COPY's mode, so the lists have the same one, or the image's user could not enter their folder. guess.py holds each
# list to its SHA-256 before it uses it.
COPY --chmod=0555 guess.py /opt/knight/guess.py
COPY --chmod=0555 lists/common.txt lists/pages.txt lists/parameters.txt /opt/knight/lists/
USER 65534:65534
ENTRYPOINT ["/opt/knight/guess.py"]
