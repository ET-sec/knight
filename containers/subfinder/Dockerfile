# subfinder for the osint lane, built by Knight from its release's source. Upstream:
# https://github.com/projectdiscovery/subfinder (MIT).
#
# Built from source, as containers/naabu/ builds naabu. The 2.17.0 release pins github.com/andybalholm/brotli v1.2.0,
# github.com/klauspost/compress v1.18.2 and golang.org/x/net v0.59.0, each with a fixable High or Critical advisory.
# go.mod names the release as a tool and raises those three past the release's pins; go.sum pins every module by hash,
# and the download checks each against go.sum (config/supply/trust.yaml, kind gosumdb). The download is the one step that
# reaches the network; every later step runs with --network=none, and the build runs with GOPROXY=off, -mod=readonly and
# GOTOOLCHAIN=local, so it uses nothing go.sum does not list and fetches no other toolchain. Bump subfinder with
# `go get -tool github.com/projectdiscovery/subfinder/v2/cmd/subfinder@<tag>` then `go mod tidy`, inside the builder image
# below, and read the step that checks the release's pins. Knight takes one error at crt.sh as this release's habit, since the
# program tries that service's database first and cannot reach it (src/knight/osint.py ALWAYS_FAILED); a release that no
# longer does would hide one true error there, and tests/live/test_subfinder_live.py alone shows it.
#
# The image holds the program alone: no key, no settings file, no shell. Both bases are pinned by the digest of their
# multi-platform index, so this builds on arm64 and amd64. The Go builder is naabu's, by the same digest.
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS build
WORKDIR /src
COPY go.mod go.sum ./
# The committed go.sum, kept aside so the step after the download can hold the image's go.sum to it.
COPY go.sum /knight/go.sum
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org
# The one step that reaches the network: every module go.mod names, each checked against go.sum, from the Go module
# proxy alone. The step after it holds go.sum unchanged and checks every downloaded module against it.
RUN go mod download
RUN --network=none cmp go.sum /knight/go.sum && go mod verify
# The release's own go.mod still requires each raised module at the pin go.mod raises, or the build stops: a release that
# raised them itself is read again, and the raise is dropped or moved past the new pin.
RUN --network=none up="$(go list -m -f '{{.Dir}}' github.com/projectdiscovery/subfinder/v2)/go.mod" && test "$(grep -cE '^[[:space:]]+github\.com/andybalholm/brotli v1\.2\.0( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+github\.com/klauspost/compress v1\.18\.2( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+golang\.org/x/net v0\.59\.0( |$)' "$up")" -eq 1
RUN --network=none GOPROXY=off go build -trimpath -ldflags='-s -w' -o /out/subfinder github.com/projectdiscovery/subfinder/v2/cmd/subfinder

# The image Knight runs: naabu's base, by the same digest, with no package added.
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
COPY --from=build --chmod=0555 /out/subfinder /usr/local/bin/subfinder
# No shell and no package manager at run time: busybox (/bin/sh), apk and its helpers are removed last, as in naabu's
# image. apk's database is kept, so a scanner still sees every package left.
RUN --network=none ["apk", "del", "--purge", "--no-cache", "apk-tools", "libapk", "ssl_client", "scanelf", "musl-utils", "busybox", "busybox-binsh", "alpine-baselayout"]
# subfinder writes its settings folder under HOME; Knight mounts /tmp and nothing else can be written.
ENV HOME=/tmp
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/subfinder"]
