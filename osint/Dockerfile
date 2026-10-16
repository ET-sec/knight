# Knight's OSINT fetcher: one small script (fetch.py) that asks one outside
# source, at the one address the gate approved, a fixed set of questions about
# one subject. Standard library only, so nothing is installed. Base pinned by
# digest, the same one the crawler uses. Knight builds this locally and tags it
# by the hash of this folder. pip and every shell are removed, so nothing in
# the image can install or run a shell. The image's certificate store checks
# each source's certificate against the endpoint's name.
FROM python:3.12-slim-trixie@sha256:a6e34c598f2467ed0e9a8d349809fcd8b5c603269512df273a0bb1784edc11b1
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
RUN python -m compileall -q /usr/local/lib/python3.12 \
    && rm -rf /usr/local/bin/pip* /usr/local/lib/python3.12/site-packages/pip /usr/local/lib/python3.12/site-packages/pip-*.dist-info \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 fetch.py /opt/knight/fetch.py
USER 65534:65534
ENTRYPOINT ["/opt/knight/fetch.py"]
