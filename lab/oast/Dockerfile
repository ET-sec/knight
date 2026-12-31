# The oast lab profile's image (lab/oast/server.py): Knight's own out-of-band
# application security testing (OAST) callback listener and a blind fixture that
# calls back to it. One image, two roles picked by the command: `listener` runs
# the copy of containers/oast/listener.py this folder holds, `beacon` runs the blind
# fixture. Standard library only, so nothing is installed. Base pinned by digest,
# the same base the lure uses, so the lab images move to a new base together. No
# package is installed. pip, ensurepip and every shell are removed, and the build
# fails if pip or ensurepip is left. No key or token is copied in: the caller
# plants the call token, and the fixture holds none.
FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
RUN std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 listener.py /opt/lab/listener.py
COPY --chmod=0555 server.py /opt/lab/server.py
USER 65534:65534
ENTRYPOINT ["/opt/lab/server.py"]
