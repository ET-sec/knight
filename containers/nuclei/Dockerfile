# nuclei for the infra lane, built by Knight: ProjectDiscovery's nuclei v3.11.1 command, Knight's wrapper scan.py and
# the templates templates.lock lists, one set for each nuclei profile.
# Upstream: https://github.com/projectdiscovery/nuclei (MIT).
#
# Built from source, as containers/naabu/ builds naabu. The v3.11.1 release binary scans with 26 fixable Critical or High rows
# (Knight's pinned Grype 0.122.1, 2026-12-15): 15 in the Go standard library it was built with, go1.26.5, and 11 in
# eight modules nuclei's own go.mod pins. go.mod names nuclei's command as a tool at v3.11.1 and raises those eight
# modules to their first fixed versions, or past one where another raise needs more (README.md); go.sum pins every
# module by hash, and the download checks each against go.sum, as naabu's does (config/supply/trust.yaml, kind
# gosumdb). The download is the one step that reaches the network; every later step runs with --network=none, and the
# build runs with GOPROXY=off, -mod=readonly and GOTOOLCHAIN=local, so it uses nothing go.sum does not list and fetches
# no other toolchain. Bump nuclei with `go get -tool github.com/projectdiscovery/nuclei/v3/cmd/nuclei@<tag>`, the
# raises again and `go mod tidy`, inside the builder image below, and read the step that checks nuclei's own pins.
#
# Both bases are pinned by the digest of their multi-platform index. The Go builder is Go 1.27.5:
# Knight's pinned Grype found four standard library rows in go1.27.3, naabu's builder, on 2026-12-16, each fixed in
# Go 1.27.5 (README.md).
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
# nuclei's own go.mod still requires each raised module at the pin go.mod raises, or the build stops: a nuclei bump
# whose release raised them itself is read again, and each raise is dropped or moved past the new pin
# (tests/test_nuclei_folder.py test_the_build_stops_once_nuclei_pins_a_raised_module_itself).
RUN --network=none up="$(go list -m -f '{{.Dir}}' github.com/projectdiscovery/nuclei/v3)/go.mod" && test "$(grep -cE '^[[:space:]]+github\.com/andybalholm/brotli v1\.2\.0( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+golang\.org/x/net v0\.56\.0( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+golang\.org/x/crypto v0\.53\.0( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+google\.golang\.org/grpc v1\.82\.1( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+github\.com/klauspost/compress v1\.18\.7( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+github\.com/getkin/kin-openapi v0\.144\.0( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+github\.com/go-git/go-git/v5 v5\.19\.1( |$)' "$up")" -eq 1 && test "$(grep -cE '^[[:space:]]+github\.com/go-jose/go-jose/v4 v4\.1\.4( |$)' "$up")" -eq 1
# The template screen (screen/): Knight's own Go program, which reads each template with
# gopkg.in/yaml.v3, the reader nuclei parses templates with, from the modules go.sum already holds, with no network. The makers' templates
# come as one module of go.mod, which go.sum pins by hash; no code of theirs is built. First the screen lays
# the listed files of it beside Knight's own, each held to its line of the list (screen/lay.go), then it judges the whole: a set folder
# other than those it knows, an empty set, a link, a file that is neither a .yaml template nor a wordlist, or a
# template that is not one YAML document of id, info, http (tcp in services, screen/service.go) and a plain flow alone, whose requests use other keys, follow a redirect off
# their own host unless the list marks it for scan.py to hold, ask another host, name interactsh or a wordlist its set does not hold, fails the build (screen/main.go). The image copies
# the sets from /screened alone.
COPY screen/ ./screen/
COPY templates/ /src/templates/
COPY templates.lock /src/templates.lock
RUN --network=none release="$(go list -m -f '{{.Dir}}' github.com/projectdiscovery/nuclei-templates)" && GOPROXY=off go run ./screen lay /src/templates.lock "$release" /src/templates /screened && GOPROXY=off go run ./screen /screened && cp "$release/LICENSE.md" /templates.LICENSE.md
RUN --network=none GOPROXY=off go build -trimpath -ldflags='-s -w' -o /out/nuclei github.com/projectdiscovery/nuclei/v3/cmd/nuclei

# The image Knight runs: the same base as wcvs's, standard library only, so nothing is installed. The screened sets are
# copied with no mode (a COPY's mode is its folders' mode too, and /opt/knight/templates must stay enterable by the
# image's user), then made read-only by every user. pip, ensurepip and every shell are then removed, and the build fails
# if pip or ensurepip is left. The cleanup runs after the binary is copied in, so it is the last step that changes the
# base (scripts/check_repo.py check_python_cleanup).
FROM python:3.15-slim-trixie@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
COPY --from=build /out/nuclei /opt/knight/bin/nuclei
COPY --from=build /screened/ /opt/knight/templates/
COPY --from=build /templates.LICENSE.md /opt/knight/templates.LICENSE.md
COPY --chmod=0444 templates.lock /opt/knight/templates.lock
RUN --network=none chmod -R a-w,a+rX /opt/knight/templates
RUN --network=none std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" && python -m compileall -q "$std" && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
# A fixed mode whatever the builder's umask: read and run, never written, by any user.
COPY --chmod=0555 scan.py /opt/knight/scan.py
USER 65534:65534
ENTRYPOINT ["/opt/knight/scan.py"]
