# grpcurl for the web lane, built by Knight: FullStory's grpcurl 1.9.4 and Knight's program describe.py, which builds
# every grpcurl command line itself from the words list and describe and prints one JSON document of a gRPC server's
# services, methods and message types. Upstream: https://github.com/fullstorydev/grpcurl (MIT).
#
# Built from source, as containers/naabu/ and containers/wcvs/ are. go.mod names grpcurl as a tool at v1.9.4 and raises
# six modules past the release's own pins, golang.org/x/net, x/crypto, x/sys, x/text and x/sync and go-jose, since a scan
# found known flaws with a fix in modules the release brings along; every other module stays at the release's pin. go.sum
# pins every module by hash, and the download checks each against go.sum (config/supply/trust.yaml, kind gosumdb; the Go
# checksum database key it pins waits for a later release). The download is the one step that reaches the network; every
# later step runs with --network=none, and the build runs with GOPROXY=off, -mod=readonly and GOTOOLCHAIN=local, so it
# uses nothing go.sum does not list and fetches no other toolchain. Bump grpcurl with
# `go get -tool github.com/fullstorydev/grpcurl/cmd/grpcurl@<tag>` then `go mod tidy`, inside the builder image below,
# and read the step that checks the release's pins.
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
# The release's own go.mod still requires each raised module at the pin go.mod raises, or the build stops: a grpcurl bump
# whose release raised them itself is read again, and the raise is dropped or moved past the new pin
# (tests/test_grpcurl.py test_the_build_stops_once_the_release_pins_the_raised_versions_itself).
RUN --network=none up="$(go list -m -f '{{.Dir}}' github.com/fullstorydev/grpcurl)/go.mod" && test "$(grep -cE '^[[:space:]]+golang\.org/x/net v0\.58\.0( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+golang\.org/x/crypto v0\.55\.0( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+golang\.org/x/sys v0\.47\.0( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+golang\.org/x/text v0\.41\.0( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+golang\.org/x/sync v0\.22\.0( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+github\.com/go-jose/go-jose/v4 v4\.1\.4( |$)' "$up")" -eq 1
# The version goes into the user agent grpcurl sends, which says dev-build without it.
RUN --network=none GOPROXY=off go build -trimpath -ldflags='-s -w -X main.version=v1.9.4' -o /out/grpcurl github.com/fullstorydev/grpcurl/cmd/grpcurl

# The image Knight runs: the same base as the wcvs image, standard library only, so nothing is installed. The one
# certificate bundle an https call trusts is Mozilla's, copied from config/authorization/ and held to its SHA-256 here.
# pip, ensurepip and every shell are removed, and the build fails if pip or ensurepip is left. The cleanup runs after the
# binary is copied in, so it is the last step that changes the base (scripts/check_repo.py check_python_cleanup).
# The binary stands beside Python, as naabu does in its image, so nothing but named files is copied beside the bundle.
FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
COPY --from=build --chmod=0555 /out/grpcurl /usr/local/bin/grpcurl
COPY cacert.pem /opt/knight/cacert.pem
RUN --network=none chmod 0444 /opt/knight/cacert.pem && echo "796f1389bfea13c0ed78f663b765baaff54a508e5483786bd6ece73c5e3e3cbe  /opt/knight/cacert.pem" | /usr/bin/sha256sum -c - && std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" && python -m compileall -q "$std" && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
# A fixed mode whatever the builder's umask: read and run, never written, by any user.
COPY --chmod=0555 describe.py /opt/knight/describe.py
USER 65534:65534
ENTRYPOINT ["/opt/knight/describe.py"]
