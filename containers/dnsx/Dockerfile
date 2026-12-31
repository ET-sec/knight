# dnsx for the osint lane, built by Knight from its release's source. Upstream: https://github.com/projectdiscovery/dnsx (MIT).
#
# Built from source as containers/subfinder/ builds subfinder: ProjectDiscovery signs no dnsx release, and a build here can raise
# a module past a known flaw the day its fix is out. go.mod names the release and raises what the release pins at a version
# with a fixable advisory; go.sum pins every module by hash, and the download checks each against go.sum
# (config/supply/trust.yaml, kind gosumdb). The download is the one step that reaches the network; every later step runs with
# --network=none, and the build runs with GOPROXY=off, -mod=readonly and GOTOOLCHAIN=local, so it uses nothing go.sum does not list
# and fetches no other toolchain. Bump dnsx with `go get -tool github.com/projectdiscovery/dnsx/cmd/dnsx@<version>` and
# `go mod tidy` inside the builder image below, then run the live test (tests/live/test_dnsx_live.py).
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
RUN --network=none GOPROXY=off go build -trimpath -ldflags='-s -w' -o /out/dnsx.bin github.com/projectdiscovery/dnsx/cmd/dnsx

# The image Knight runs: the same base as wcvs's, standard library only, so nothing is installed. pip, ensurepip and every
# shell are removed, and the build fails if pip or ensurepip is left. The cleanup runs after the binary is copied in, so it is
# the last step that changes the base (scripts/check_repo.py check_python_cleanup).
FROM python:3.15-slim-trixie@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
# The name it leaves the first stage under has an extension, so the trust check reads it as one file, not a folder.
COPY --from=build /out/dnsx.bin /opt/knight/bin/dnsx
RUN --network=none std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" && python -m compileall -q "$std" && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
# A fixed mode whatever the builder's umask: read and run, never written, by any user.
COPY --chmod=0555 resolve.py /opt/knight/resolve.py
USER 65534:65534
ENTRYPOINT ["/opt/knight/resolve.py"]
