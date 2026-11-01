# Knight's crawler: Scrapling's HTTP fetcher and spider behind a small
# same-host crawl script (crawl.py). No browser is installed in this image.
# Upstream: https://github.com/D4Vinci/Scrapling (BSD-3-Clause), pinned in
# requirements.txt by version and hash. Base pinned by digest. Knight builds
# this locally and tags it by the hash of this folder. pip and every shell are
# removed after install, so nothing in the image can install or run a shell.
FROM python:3.12-slim-trixie@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
COPY requirements.txt /opt/knight/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/requirements.txt \
    && python -m compileall -q /usr/local/lib/python3.12 \
    && rm -rf /usr/local/bin/pip* /usr/local/lib/python3.12/site-packages/pip /usr/local/lib/python3.12/site-packages/pip-*.dist-info \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 crawl.py /opt/knight/crawl.py
USER 65534:65534
ENTRYPOINT ["/opt/knight/crawl.py"]
