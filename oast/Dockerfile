# Knight's own callback listener (listener.py): a small server that waits on the
# callback network inside knight-net for the lab application to call back when a
# blind weakness is reached, and records a fixed, closed line per interaction
# with the raw bytes kept under their own hash. It never reaches out. Standard
# library only, so nothing is installed. Base pinned by digest, the same one the
# agent probe, the replay tool, the crawler and the OSINT fetcher use, so one pin
# serves them all. Knight builds this locally and tags it by the hash of this
# folder. pip, ensurepip and every shell are removed, and the build fails if pip
# or ensurepip is left, so nothing in the image can install or run a shell.
FROM python:3.15-slim-trixie@sha256:65a65fc7b30b06cb6df4930fd4650697cb23f4c2698ab81fc87e4b031bc36928
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
RUN std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && python -m compileall -q "$std" \
    && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 listener.py /opt/knight/listener.py
USER 65534:65534
ENTRYPOINT ["/opt/knight/listener.py"]
