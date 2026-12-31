# Zeek for the capture lane's parse call: Zeek's own image cut down to Zeek
# alone, with Knight's script that prints the rows zeek_v1 reads and Knight's
# in-image wrapper. Upstream: https://zeek.org (BSD-3-Clause).
#
# Zeek signs its source archive and no image: on 2026-12-22 no signature,
# attestation or package list stood beside this one. tool.lock names it by the
# digest of its multi-platform index (amd64 and arm64), as containers/zap/tool.lock names
# ZAP's. Docker pulls the base by that digest; the build fetches nothing else
# of Zeek's. Its trust row pins no identity, so knight tools install takes this
# digest and no other (supply.ORDERED).
#
# harden.py runs once, in exec form, with the image's own python3, so no shell
# is needed. It takes out python3, perl, git, jq, net-tools, procps, the shells,
# and every program in Zeek's bin folder but zeek, then fails the build if any
# is left; python3 goes last of all. The step after it runs zeek with
# --parse-only on knight_rows.zeek, with no shell either: the build fails when
# zeek no longer starts, or when an option the script sets, the password
# capture ones and the tunnel analyzers among them, is not one Zeek 9.0.2 has.

# The in-image wrapper (wrapper/), which Knight starts as the first process
# of a call whose profile declares output (src/knight/container.py), as
# containers/tshark/Dockerfile builds it. Knight stages wrapper/ into this build context
# (src/knight/images.py, stage_wrapper) and its folder hash covers it. One
# static binary from the standard library alone, built with the Go builder
# containers/naabu/Dockerfile pins, the same digest, so Dependabot moves one pin.
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS wrapper
WORKDIR /src
COPY wrapper/ ./
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=off
RUN ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", "/out/knight-wrapper", "."]

FROM zeek/zeek:9.0.2@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366
USER root
COPY --chmod=0555 knight_rows.zeek harden.py /opt/knight/
RUN ["/usr/bin/python3", "-I", "-B", "/opt/knight/harden.py"]
RUN ["/usr/local/zeek/bin/zeek", "--parse-only", "/opt/knight/knight_rows.zeek"]
COPY --from=wrapper --chmod=0555 /out/knight-wrapper /usr/local/bin/knight-wrapper
USER 65534:65534
ENTRYPOINT ["/usr/local/zeek/bin/zeek"]
