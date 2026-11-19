# The test tool image for tests/test_wrapper_live.py: the in-image wrapper
# (wrapper/) beside a small POSIX sh probe, so the lab job can run a wrapped
# call whose tool tries the things that test file names and nothing else.
# It is built only there, on the lanes daemon through tests/livelab.py
# `docker`, and never by Knight or for a call; no profile names it.
#
# The wrapper stage is nmap/Dockerfile's, word for word, with the same Go
# builder digest, and tests/test_wrapper_live.py stages wrapper/ into the
# build context through src/knight/images.py `stage_wrapper`, as Knight does
# for nmap and naabu. The run stage is the Alpine base nmap/ and naabu/ pin,
# by the same digest. busybox stays, since the probe is a shell script.
FROM golang:1.27.3-alpine3.24@sha256:fa3d596898d9f126af7c01d14ee7597bab3f39cccf392ef36b69fe77cd681f18 AS wrapper
WORKDIR /src
COPY wrapper/ ./
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=off
RUN ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", "/out/knight-wrapper", "."]

FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
COPY --chmod=0555 probe.sh /usr/local/bin/wrapper-probe
COPY --from=wrapper --chmod=0555 /out/knight-wrapper /usr/local/bin/knight-wrapper
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/wrapper-probe"]
