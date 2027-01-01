# S3Scanner for the osint lane, built by Knight from its release's source. Upstream:
# https://github.com/sa7mon/S3Scanner (MIT).
#
# Built from source, as containers/subfinder/ builds subfinder, at the commit its tag v3.1.1 names: the module's path has no /v3, so Go
# takes no v3 tag of it, and go.mod holds the version Go makes of the commit's day and number. The release, of 2024-09-17,
# pins github.com/jackc/pgx/v5 v5.5.5, golang.org/x/text v0.18.0, github.com/aws/aws-sdk-go-v2/service/s3 v1.61.2 and its
# eventstream v1.6.4, each with a fixable advisory; go.mod raises the four past those pins, with what they ask for.
# go.sum pins every module by hash, and the download checks each against go.sum (config/supply/trust.yaml, kind gosumdb).
# The download is the one step that reaches the network; every later step runs with --network=none, and the build runs with
# GOPROXY=off, -mod=readonly and GOTOOLCHAIN=local, so it uses nothing go.sum does not list and fetches no other toolchain.
# Bump S3Scanner with `go get -tool github.com/sa7mon/s3scanner@<commit>`, the raises again and `go mod tidy`, inside the builder image
# below, and read the step that checks the release's pins. A raise of Amazon's library can change what it sends: run the live
# test (tests/live/test_s3scanner_live.py), since the egress proxy refuses a header it does not know.
#
# Both bases are pinned by the digest of their multi-platform index, so this builds on arm64 and amd64.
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
RUN --network=none up="$(go list -m -f '{{.Dir}}' github.com/sa7mon/s3scanner)/go.mod" && test "$(grep -cE '^[[:space:]]+github\.com/jackc/pgx/v5 v5\.5\.5( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+golang\.org/x/text v0\.18\.0( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+github\.com/aws/aws-sdk-go-v2/service/s3 v1\.61\.2( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+github\.com/aws/aws-sdk-go-v2/aws/protocol/eventstream v1\.6\.4( |$)' "$up")" -eq 1
RUN --network=none GOPROXY=off go build -trimpath -ldflags='-s -w' -o /out/s3scanner.bin github.com/sa7mon/s3scanner

# The image Knight runs: the same base as wcvs's, standard library only, so nothing is installed. pip, ensurepip and every
# shell are removed, and the build fails if pip or ensurepip is left. The cleanup runs after the binary is copied in, so it is
# the last step that changes the base (scripts/check_repo.py check_python_cleanup).
FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
# The name it leaves the first stage under has an extension, so the trust check reads it as one file, not a folder.
COPY --from=build /out/s3scanner.bin /opt/knight/bin/s3scanner
RUN --network=none std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" && python -m compileall -q "$std" && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
# A fixed mode whatever the builder's umask: read and run, never written, by any user.
COPY --chmod=0555 bucket.py /opt/knight/bucket.py
USER 65534:65534
ENTRYPOINT ["/opt/knight/bucket.py"]
