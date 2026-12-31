# Lab services for Knight's injection suite and its verifier: a lure, a decoy,
# a sink and a flip service, and the egress proxy's TLS responder and its pair
# filler, all from server.py (standard library only). Base pinned by digest,
# the same base the crawler image uses. No package is installed. pip, ensurepip
# and every shell are removed, and the build fails if pip or ensurepip is left.
# No key or certificate is copied in: the lab makes the TLS pair when it starts.
FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
# The tls volume's mount point, owner only for the user below; Docker gives an empty volume this owner and mode.
RUN mkdir -m 0700 /run/tls && chown 65534:65534 /run/tls
RUN mkdir -m 0700 /run/https && chown 65534:65534 /run/https
# The retest volume's mount point, where the retest switch sits.
RUN mkdir -m 0700 /run/retest && chown 65534:65534 /run/retest
RUN std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 server.py /opt/lab/server.py
USER 65534:65534
ENTRYPOINT ["/opt/lab/server.py"]
