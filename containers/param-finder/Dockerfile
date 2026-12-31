# Knight's parameter finder: one small script (find.py) that asks one page, at the
# one address and port the gate approved, whether it honours a query parameter
# name that no link shows, from the word list beside it (names.txt). GET alone.
# Standard library only, so nothing is installed. Base pinned by digest, the same
# one the crawler and the replay tool use, so one pin serves them all. Knight
# builds this locally and tags it by the hash of this folder. pip, ensurepip and
# every shell are removed, and the build fails if pip or ensurepip is left.
FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
RUN std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && python -m compileall -q "$std" \
    && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 find.py /opt/knight/find.py
COPY --chmod=0444 names.txt names.LICENSE /opt/knight/
USER 65534:65534
ENTRYPOINT ["/opt/knight/find.py"]
