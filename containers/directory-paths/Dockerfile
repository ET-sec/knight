# Knight's own reader of a collected Windows directory: one script (paths.py)
# that reads one zip of a collector's JSON files from standard input and
# prints who reaches a computer as its administrator, by ids alone, and what
# it did not read, by name. It is not BloodHound. It sends nothing and is run
# with no network. Standard library only, so nothing is installed. Base pinned
# by digest, the Python 3.15 one the replay tool, the canary tool and
# caldera-import use, so one pin serves them. Knight builds this locally and
# tags it by the hash of this folder and of wrapper/. pip, ensurepip and every
# shell are removed, and the build fails if pip or ensurepip is left.

# The in-image wrapper (wrapper/), which Knight starts as the first process
# of a call whose profile declares output (src/knight/container.py), as
# containers/zeek/Dockerfile builds it: the file reaches the reader as input frames.
# Knight stages wrapper/ into this build context (src/knight/images.py,
# stage_wrapper). The Go builder is the one containers/naabu/Dockerfile pins, the same
# digest, so Dependabot moves one pin.
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS wrapper
WORKDIR /src
COPY wrapper/ ./
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=off
RUN ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", "/out/knight-wrapper", "."]

FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
# Before the pip check below, which is the last step that may look at another stage's file.
COPY --from=wrapper --chmod=0555 /out/knight-wrapper /usr/local/bin/knight-wrapper
RUN std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && python -m compileall -q "$std" \
    && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 paths.py /opt/knight/paths.py
USER 65534:65534
ENTRYPOINT ["/opt/knight/paths.py"]
