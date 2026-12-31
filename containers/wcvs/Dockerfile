# The Web Cache Vulnerability Scanner for the web lane, built by Knight: Hackmanit's WCVS at the commit it tagged 2.0.0,
# and Knight's wrapper cache.py, which proves the cache keys the knightcb buster, runs WCVS through its own proxy and
# prints WCVS's finished report with the proxy's counts put first. Upstream: https://github.com/Hackmanit/Web-Cache-Vulnerability-Scanner
# (Apache-2.0).
#
# Built from source, as containers/naabu/ builds naabu. The 2.0.0 release binaries
# carry golang.org/x/net v0.43.0, golang.org/x/text v0.28.0 and github.com/klauspost/compress v1.18.0, the release's
# own pins, each with a fixable High advisory. go.mod names WCVS as a tool at the commit tagged 2.0.0, which the Go
# module proxy names v0.0.0-20250824140513-dcbff2215b7a since the tag has no v, and raises those three modules past the
# release's pins;
# go.sum pins every module by hash, and the download checks each against go.sum, as naabu's does
# (config/supply/trust.yaml, kind gosumdb; the Go checksum database key it pins waits for a later release). The
# download is the one step that reaches the network; every later step runs with --network=none, and the build runs
# with GOPROXY=off, -mod=readonly and GOTOOLCHAIN=local, so it uses nothing go.sum does not list and fetches no other
# toolchain. Bump WCVS with
# `go get -tool github.com/Hackmanit/Web-Cache-Vulnerability-Scanner@<tag>` then `go mod tidy`, inside the builder image
# below, and read the step that checks the release's pins.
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
# The release's own go.mod still requires each raised module at the pin go.mod raises, or the build stops: a WCVS bump
# whose release raised them itself is read again, and the raise is dropped or moved past the new pin
# (tests/test_wcvs.py test_the_build_stops_once_the_release_pins_the_raised_versions_itself).
RUN --network=none up="$(go list -m -f '{{.Dir}}' github.com/Hackmanit/Web-Cache-Vulnerability-Scanner)/go.mod" && test "$(grep -cE '^[[:space:]]+golang\.org/x/net v0\.43\.0( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+golang\.org/x/text v0\.28\.0( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+github\.com/klauspost/compress v1\.18\.0( |$)' "$up")" -eq 1
RUN --network=none GOPROXY=off go build -trimpath -ldflags='-s -w' -o /out/wcvs.bin github.com/Hackmanit/Web-Cache-Vulnerability-Scanner

# The image Knight runs: the same base, standard library only, so nothing is installed. pip, ensurepip and every shell
# are removed, and the build fails if pip or ensurepip is left. The cleanup runs after the binary is copied in, so it
# is the last step that changes the base (scripts/check_repo.py check_python_cleanup).
FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
# The name it leaves the first stage under has an extension, so the trust check reads it as one file, not a folder.
COPY --from=build /out/wcvs.bin /opt/knight/bin/wcvs
# The trust list tlspipe.py checks a target's certificate against: Mozilla's bundle, config/authorization/cacert.pem
# byte for byte, made read only and checked against the SHA-256 trust.PINNED names before the cleanup
# (scripts/check_repo.py check_tool_trust). It is copied with no mode, as containers/signin/Dockerfile says why.
COPY cacert.pem /opt/knight/cacert.pem
RUN --network=none chmod 0444 /opt/knight/cacert.pem && echo "796f1389bfea13c0ed78f663b765baaff54a508e5483786bd6ece73c5e3e3cbe  /opt/knight/cacert.pem" | /usr/bin/sha256sum -c - && std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" && python -m compileall -q "$std" && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
# A fixed mode whatever the builder's umask: read and run, never written, by any user.
COPY --chmod=0555 cache.py /opt/knight/cache.py
# Knight's pipe, whose TLS context cache.py checks the target's certificate by, which WCVS never does. containers/smugglex/ holds
# the same file, and a test holds the two equal.
COPY --chmod=0555 tlspipe.py /opt/knight/tlspipe.py
# Whether the cache keeps the run's pages from the site's visitors, which cache.py looks at before, during and after the run.
# containers/smugglex/ holds the same file, and a test holds the two equal.
COPY --chmod=0555 visitor.py /opt/knight/visitor.py
# Knight's own cache deception check, which cache.py runs before it proves the cache key.
COPY --chmod=0555 deception.py /opt/knight/deception.py
USER 65534:65534
ENTRYPOINT ["/opt/knight/cache.py"]
