# Knight's crawler: Scrapling's HTTP fetcher and spider behind a small
# same-host crawl script (crawl.py). No browser is installed in this image.
# Upstream: https://github.com/D4Vinci/Scrapling (BSD-3-Clause), pinned in
# requirements.txt by version and hash. Base pinned by digest. Knight builds
# this locally and tags it by the hash of this folder.
FROM python:3.12-slim-trixie@sha256:a6e34c598f2467ed0e9a8d349809fcd8b5c603269512df273a0bb1784edc11b1
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
COPY requirements.txt /opt/knight/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/requirements.txt \
    && python -m compileall -q /usr/local/lib/python3.12 \
    && rm -f /usr/local/bin/pip* /bin/sh.distrib
COPY --chmod=0555 crawl.py /opt/knight/crawl.py
USER 65534:65534
ENTRYPOINT ["/opt/knight/crawl.py"]
