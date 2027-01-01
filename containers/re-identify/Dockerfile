# Knight's re-identify image: LIEF behind a small reader (identify.py) that
# takes a binary on standard input and reports its format, architecture and
# hardening flags as typed fields. Upstream:
# https://github.com/lief-project/LIEF (Apache-2.0), pinned in
# requirements.txt by version and hash. Every base is pinned by digest. Knight
# builds this through knight tools install, from the consented lock
# (containers/re-identify/tool.lock), and tags it by the hash of this folder. pip,
# ensurepip and every shell are removed after install, and the build fails if
# pip or ensurepip is left.
#
# The in-image wrapper (wrapper/) hands the reader its binary: Knight starts
# it as the first process of a call whose profile declares output, it checks
# each input body and writes it to the tool's standard input
# (src/knight/container.py). The entrypoint stays the tool. Knight stages
# wrapper/ into this build context (src/knight/images.py, stage_wrapper) and
# its folder hash covers it. One static binary from the standard library
# alone, built with the Go builder containers/naabu/Dockerfile pins, the same digest.
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS wrapper
WORKDIR /src
COPY wrapper/ ./
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=off
RUN --network=none ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", "/out/knight-wrapper", "."]

FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
# The wrapper is copied in first, so the check for a pip left behind, in the RUN below, is the last step that could bring one.
COPY --from=wrapper --chmod=0555 /out/knight-wrapper /usr/local/bin/knight-wrapper
COPY requirements.txt /opt/knight/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/requirements.txt \
    && std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && python -m compileall -q "$std" \
    && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 identify.py /opt/knight/identify.py
USER 65534:65534
ENTRYPOINT ["/opt/knight/identify.py"]
