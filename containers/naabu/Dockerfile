# naabu for the scout lane, built by Knight. ProjectDiscovery's own image
# (projectdiscovery/naabu) ships old Alpine packages and a binary built with an
# old Go, so a scan finds fixable Critical and High bugs in it even on the
# newest release. This folder rebuilds the same naabu release from source.
# Upstream: https://github.com/projectdiscovery/naabu (MIT).
#
# go.mod names the naabu release as a tool and go.sum pins every module by
# hash; -mod=readonly refuses anything go.sum does not already list, and
# GOTOOLCHAIN=local keeps Go from fetching another toolchain. go.mod also
# raises golang.org/x/net past the release's own pin to pick up its fixes.
# Bump naabu with `go get -tool github.com/projectdiscovery/naabu/v2/cmd/naabu@<tag>`
# then `go mod tidy`, inside the builder image below. Dependabot (gomod)
# proposes the same bumps.
#
# Both bases are pinned by the digest of their multi-platform index, so this
# builds on arm64 and amd64. Alpine packages are pinned by version; Alpine
# keeps only the newest build of each package in a release branch, so when a
# fix lands the old version disappears, this build fails loudly, and the pin
# is raised by hand (docs/tools/scout.md, "Built images and their pins").
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS build
# nmap is here for one file of its package, the questions nmap asks a port to learn its service and version, which naabu reads.
# No program of it reaches the image that runs.
RUN ["apk", "add", "--no-cache", "build-base=0.5-r4", "libpcap-dev=1.10.7-r0", "nmap=7.99-r0"]
WORKDIR /src
COPY go.mod go.sum ./
# The committed go.sum, kept aside so the step after the download can hold the image's go.sum to it.
COPY go.sum /knight/go.sum
ENV CGO_ENABLED=1 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org
# The one Go step that reaches the network: every module go.mod names, each checked against go.sum, from the Go module
# proxy alone, so nothing falls back to a fetch from a module's own host. The step after it holds go.sum unchanged and
# checks every downloaded module against it, and every later Go step runs with --network=none, so the build reads
# exactly the committed sums (supply.pin_problems
# holds a gosumdb folder to this shape: supply._go_runs). The two Alpine package installs, each package pinned by
# version, are the only other steps with the network; apk checks each package against the keys of the base, which is
# pinned by digest.
RUN go mod download
RUN --network=none cmp go.sum /knight/go.sum && go mod verify
# naabu 2.7.0 raised -rate 1000 to 1500 when it ran unprivileged, as Knight
# runs it (pkg/runner/validate.go, ValidateOptions: options.Rate ==
# DefaultRateSynScan becomes DefaultRateConnectScan), so a scope rate of 1000
# would have sent 1500 connects a second. 2.8.0 leaves a rate the command line
# set alone (options.RateSet) and raises only its own default. Knight always
# sets one, and the build still drops the branch, so naabu sends at the rate
# Knight gives it whatever that flag reads. The module cache is read only, so the naabu module, checked
# against go.sum by go mod download, is copied and the copy is patched. The
# build fails unless the line matches exactly once, so a release that changes
# it is read again and the patch is dropped once upstream stops raising it.
# It fails too if a Go file other than pkg/runner/default.go, which defines
# DefaultRateConnectScan, and validate.go names it, tests aside, so a second
# place that raises the rate to it is read before it ships. Neither check
# finds a raise written another way: on every naabu bump, read the release's
# rate handling (where options.Rate is set) whether or not the build passes.
RUN --network=none cp -R "$(go list -m -f '{{.Dir}}' github.com/projectdiscovery/naabu/v2)" naabu && chmod -R u+w naabu
WORKDIR /src/naabu
RUN --network=none test "$(grep -rlF DefaultRateConnectScan . | grep '\.go$' | grep -v '_test\.go$' | sort | tr '\n' ' ')" = './pkg/runner/default.go ./pkg/runner/validate.go '
WORKDIR /src/naabu/pkg/runner
RUN --network=none test "$(grep -cF '} else if !privileges.IsPrivileged && !options.RateSet && options.Rate == DefaultRateSynScan {' validate.go)" -eq 1 && sed -e 's/} else if !privileges\.IsPrivileged && !options\.RateSet && options\.Rate == DefaultRateSynScan {/} else if false {/' validate.go > validate.go.new && mv validate.go.new validate.go && test "$(grep -cF '} else if false {' validate.go)" -eq 1 && ! grep -qF 'options.Rate == DefaultRateSynScan' validate.go
# Three more mends, in knight.go beside this file, which says what each is for: a sweep cut at -max-runtime says so on standard
# output, each connection of the service version engine takes its turn at the sweep's rate, and a UDP port gets each packet nmap's
# file has for it in turn. The build fails unless each line
# edited here stands exactly once, and unless the engine is made and its options are set in this one place, so a release that
# opens such a connection another way is read before it ships.
COPY knight.go ./
RUN --network=none test "$(grep -cF 'gologger.Warning().Msgf("Max runtime %s reached, stopped sending probes: results are partial\n", d)' maxruntime.go)" -eq 1 && sed -i -e 's/gologger\.Warning()\.Msgf("Max runtime .*", d)/gologger.Silent().Msgf("%s", stoppedLine)/' maxruntime.go && test "$(grep -cF 'gologger.Silent().Msgf("%s", stoppedLine)' maxruntime.go)" -eq 1
RUN --network=none test "$(grep -cF 'opts = append(opts, fingerprint.WithFastMode(r.options.ServiceVersionFast))' runner.go)" -eq 1 && test "$(grep -rlF 'fingerprint.New(' .. | grep '\.go$' | grep -v '_test\.go$')" = '../runner/runner.go' && test "$(grep -cF 'fingerprint.New(' runner.go)" -eq 1 && sed -i -e 's/opts = append(opts, fingerprint\.WithFastMode(r\.options\.ServiceVersionFast))/opts = append(opts, fingerprint.WithFastMode(r.options.ServiceVersionFast), fingerprint.WithDialer(r.pacedDial))/' runner.go && test "$(grep -cF 'fingerprint.WithDialer(r.pacedDial))' runner.go)" -eq 1
RUN --network=none test "$(grep -cF 'r.scanner.SetUDPProbeProvider(udpProbeAdapter{db: db})' udp_probes.go)" -eq 1 && sed -i -e 's/r\.scanner\.SetUDPProbeProvider(udpProbeAdapter{db: db})/r.scanner.SetUDPProbeProvider(\&eachProbe{db: db, asked: map[int]int{}})/' udp_probes.go && test "$(grep -cF 'SetUDPProbeProvider(&eachProbe{db: db, asked: map[int]int{}})' udp_probes.go)" -eq 1
# Without the questions of nmap's file naabu goes on as if none had been asked for, and says so in a warning that -silent hides.
# These four lines end the run instead, so no call reads as one that asked.
RUN --network=none test "$(grep -c 'gologger\.Warning()\.Msgf("could not .*, skipping -sV' runner.go)" -eq 2 && sed -i -e '/Msgf("could not .*, skipping -sV/s/gologger\.Warning()/gologger.Fatal()/' runner.go && test "$(grep -c 'gologger\.Fatal()\.Msgf("could not .*, skipping -sV' runner.go)" -eq 2
RUN --network=none test "$(grep -c 'gologger\.Warning()\.Msgf("could not .*-uP' udp_probes.go)" -eq 2 && sed -i -e '/Msgf("could not .*-uP/s/gologger\.Warning()/gologger.Fatal()/' udp_probes.go && test "$(grep -c 'gologger\.Fatal()\.Msgf("could not .*-uP' udp_probes.go)" -eq 2
# A replace in the image's copy of go.mod points the build at the patched
# copy; this folder's go.mod and go.sum stay as committed, and every other
# module is still checked against go.sum. (A Go workspace would not do: it
# loads modules that go.sum does not list. go build -overlay would not
# either: Go refuses an overlay for a file under the module cache.) The
# binary's build information then names naabu as v2.8.0 => ./naabu (devel)
# with no sum, so an image scan cannot match naabu's own advisories
# (LIMITATIONS.md).
WORKDIR /src
RUN --network=none go mod edit -replace=github.com/projectdiscovery/naabu/v2=./naabu && GOPROXY=off go build -trimpath -ldflags='-s -w' -o /out/naabu github.com/projectdiscovery/naabu/v2/cmd/naabu

# The in-image wrapper (wrapper/), which Knight starts as the first process
# of a call whose profile declares output (src/knight/container.py). The
# entrypoint stays the tool, so the lab name lookup and every other call run
# it directly. Knight stages wrapper/ into this build context
# (src/knight/images.py, stage_wrapper) and its folder hash covers it. One
# static binary from the standard library alone, built on the same Go
# builder digest as the naabu stage above.
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS wrapper
WORKDIR /src
COPY wrapper/ ./
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=off
RUN --network=none ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", "/out/knight-wrapper", "."]

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN ["apk", "add", "--no-cache", "--upgrade", "libpcap=1.10.7-r0", "libcrypto3=3.5.10-r0", "libssl3=3.5.10-r0", "zlib=1.4-r0"]
COPY --from=build --chmod=0555 /out/naabu /usr/local/bin/naabu
# The folder is made first: a COPY that makes one gives it the file's own mode, and a folder of mode 0444 lets nobody but root
# in. The user naabu runs as then reads the file here, while the image still has a program to read it with.
RUN --network=none ["mkdir", "-m", "0755", "/usr/share/nmap"]
COPY --from=build --chmod=0444 /usr/share/nmap/nmap-service-probes /usr/share/nmap/nmap-service-probes
USER 65534:65534
RUN --network=none ["test", "-r", "/usr/share/nmap/nmap-service-probes"]
USER 0:0
COPY --from=wrapper --chmod=0555 /out/knight-wrapper /usr/local/bin/knight-wrapper
# No shell and no package manager at run time: Knight starts the binary
# directly, so busybox (/bin/sh), apk and its helpers are removed last.
# alpine-baselayout depends on busybox, so it goes too, and apk then purges
# what only they needed: alpine-baselayout-data (/etc/passwd, /etc/services,
# /etc/protocols, /tmp) and the CA bundle. Neither tool reads them (scans
# match the unstripped image, uid 65534 needs no passwd entry, Knight mounts
# /tmp). apk's database is kept, so a scanner still sees every package left.
RUN --network=none ["apk", "del", "--purge", "--no-cache", "apk-tools", "libapk", "ssl_client", "scanelf", "musl-utils", "busybox", "busybox-binsh", "alpine-baselayout"]
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/naabu"]
