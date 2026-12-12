# Knight's agent fingerprint probe: one small script (probe.py) that sends one
# GET to each path of a fixed list, on the one address and port the gate
# approved, and prints the hash, length, markers and version it found in each
# reply. Standard library only, so nothing is installed. Base pinned by
# digest, the same one the replay tool, the crawler and the OSINT fetcher use,
# so one pin serves them all. Knight builds this locally and tags it by the
# hash of this folder. pip, ensurepip and every shell are removed, and the
# build fails if pip or ensurepip is left, so nothing in the image can install
# or run a shell.
FROM python:3.15-slim-trixie@sha256:41ffdbb4535cfbbf0217721cee1e491b961b3e72f2bd53b5504317a11f3ad381
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
RUN std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && python -m compileall -q "$std" \
    && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 probe.py /opt/knight/probe.py
USER 65534:65534
ENTRYPOINT ["/opt/knight/probe.py"]
