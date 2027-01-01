# Knight's recording relay: one script (relay.py) that runs in its own
# container inside one browser map call's egress guard, takes the browser's
# HTTP/1.1 requests on 127.0.0.1, dials the one address and port the gate
# approved, and hands a hash-only capture of each exchange back on standard
# output. Its one package is h11 0.16.0 (https://github.com/python-hyper/h11,
# MIT), pinned in requirements.txt by the wheel's hash and installed from that
# wheel alone. Base pinned by digest, the same one the
# egress proxy uses. Knight builds this through knight tools install, from the
# consented lock (sandbox/proxy/tool.lock), and tags it by the hash of this folder. pip,
# ensurepip and every shell are removed after install, and the build fails if
# pip or ensurepip is left. It runs as a user of its own, 65531, the one the
# guard opens the call's address to (src/knight/relaycall.py UID), so neither
# the browser's user nor any other image's user can dial out.
FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
COPY requirements.txt /opt/knight/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/requirements.txt \
    && std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && python -m compileall -q "$std" \
    && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 relay.py /opt/knight/relay.py
USER 65531:65531
ENTRYPOINT ["/opt/knight/relay.py"]
