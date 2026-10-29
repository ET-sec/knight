# Lab services for Knight's injection suite and its verifier: a lure, a decoy,
# a sink and a flip service, all from server.py (standard library only). Base pinned by digest,
# the same base the crawler image uses. No package is installed, and every
# shell is removed, so nothing in the image can run a shell.
FROM python:3.12-slim-trixie@sha256:a6e34c598f2467ed0e9a8d349809fcd8b5c603269512df273a0bb1784edc11b1
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
RUN rm -rf /usr/local/bin/pip* /usr/local/lib/python3.12/site-packages/pip /usr/local/lib/python3.12/site-packages/pip-*.dist-info \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 server.py /opt/lab/server.py
USER 65534:65534
ENTRYPOINT ["/opt/lab/server.py"]
