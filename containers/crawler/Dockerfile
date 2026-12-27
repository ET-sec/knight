# Knight's crawler: Scrapling's HTTP fetcher and spider behind a small
# same-host crawl script (crawl.py). No browser is installed in this image,
# and the Node.js drivers of playwright and patchright, which the crawl never
# starts, are removed; the build then imports what crawl.py imports.
# Upstream: https://github.com/D4Vinci/Scrapling (BSD-3-Clause), pinned in
# requirements.txt by version and hash. Base pinned by digest. Knight builds
# this locally and tags it by the hash of this folder. pip, ensurepip and
# every shell are removed after install, and the build fails if pip or
# ensurepip is left.
FROM python:3.15-slim-trixie@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f
# SCRAPLING_INTERNAL_REQUESTS=1 keeps private addresses reachable. Scrapling 0.5.4 can refuse them itself (0); 1 is its
# default today, set here by name so a release that changes the default cannot end crawls of an approved internal
# host. The gate and the egress guard decide which addresses a crawl may reach.
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp SCRAPLING_INTERNAL_REQUESTS=1
COPY requirements.txt /opt/knight/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/requirements.txt \
    && std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && rm -rf "$pure/playwright/driver" "$pure/patchright/driver" \
    && python -c "from scrapling.fetchers import FetcherSession; from scrapling.parser import Selector; from scrapling.spiders import Request, Response, Spider" \
    && python -m compileall -q "$std" \
    && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 crawl.py /opt/knight/crawl.py
USER 65534:65534
ENTRYPOINT ["/opt/knight/crawl.py"]
