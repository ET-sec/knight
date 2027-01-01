# kubescape for the cloud-audit lane, built by Knight: kubescape's own command from its Go module, the framework files
# in rules/, Knight's script scan.py, which judges one recorded cluster file and reaches no cluster, and Knight's
# in-image wrapper. Upstream: https://github.com/kubescape/kubescape (Apache-2.0).
#
# Built from source, as containers/nuclei/ builds nuclei. The project's ready image on quay.io carries a signature whose
# public key is published nowhere, so Knight cannot check it (README.md). go.mod names kubescape's command as a tool;
# go.sum pins every module by hash, and the download checks each against go.sum (config/supply/trust.yaml, kind
# gosumdb). The download is the one step that reaches the network; every later step runs with --network=none, and the
# build runs with GOPROXY=off, -mod=readonly and GOTOOLCHAIN=local, so it uses nothing go.sum does not list and fetches
# no other toolchain. Bump kubescape with `go get -tool github.com/kubescape/kubescape/v4@<tag>` and the raises again,
# each to a version named by hand, inside the builder image below, and never `go mod tidy`, which adds a missing module
# at its newest version. module-dates.txt gives each module's date, none younger than seven days. README.md has the
# steps, and says how the files in rules/ are taken.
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
# Go obeys a replace or an exclude line in the main module alone, so kubescape's own would be dropped with no word and
# this build would be another program than the project's. go.mod carries each of them, and the build stops when the two
# files differ in one: a release that adds, drops or moves such a line is read again.
RUN --network=none up="$(go list -m -f '{{.Dir}}' github.com/kubescape/kubescape/v4)/go.mod" && test -s "$up" && grep -E '=>|^[[:space:]]*exclude([[:space:]]|[(])' "$up" > /knight/theirs && grep -E '=>|^[[:space:]]*exclude([[:space:]]|[(])' go.mod > /knight/ours && cmp /knight/theirs /knight/ours
RUN --network=none GOPROXY=off go build -trimpath -ldflags='-s -w' -o /out/kubescape github.com/kubescape/kubescape/v4

# The in-image wrapper (sandbox/wrapper/), which Knight starts as the first process of a call whose profile declares
# output (src/knight/container.py), as containers/zeek/Dockerfile builds it. Knight stages wrapper/ into this build
# context (src/knight/images.py, stage_wrapper) and its folder hash covers it. One static binary from the standard
# library alone, built with the Go builder containers/naabu/Dockerfile pins, the same digest.
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS wrapper
WORKDIR /src
COPY wrapper/ ./
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=off
RUN --network=none ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", "/out/knight-wrapper", "."]

# The image Knight runs: nuclei's and wcvs's base, standard library only, so nothing is installed. The files of rules/
# are copied with no mode (a COPY's mode is its folders' mode too), held to hold the three settings files and one
# framework at least, then made read-only by every user. pip, ensurepip and every shell are then removed, and the build
# fails if pip or ensurepip is left. The cleanup runs after everything another stage hands over, so it is the last step
# that changes the base (scripts/check_repo.py check_python_cleanup).
FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
COPY --from=build --chmod=0555 /out/kubescape /opt/knight/bin/kubescape
COPY rules/ /opt/knight/artifacts/
COPY --from=wrapper --chmod=0555 /out/knight-wrapper /usr/local/bin/knight-wrapper
RUN --network=none test -s /opt/knight/artifacts/attack-tracks.json && test -s /opt/knight/artifacts/controls-inputs.json && test -s /opt/knight/artifacts/exceptions.json && test -s /opt/knight/artifacts/mitre.json && test -s /opt/knight/artifacts/nsa.json && chmod -R a-w,a+rX /opt/knight/artifacts
RUN --network=none std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" && python -m compileall -q "$std" && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
# A fixed mode whatever the builder's umask: read and run, never written, by any user.
COPY --chmod=0555 scan.py /opt/knight/scan.py
USER 65534:65534
ENTRYPOINT ["/opt/knight/scan.py"]
