# Knight's credential broker: one small script (serve.py) that runs in its own
# container inside one call's egress guard, reads the source's key once from
# standard input, and forwards the tool's listed requests to the one address the
# gate approved with that key added. Standard library only, so nothing is
# installed. Base pinned by digest, the same one the OSINT fetcher uses. Knight
# builds this locally and tags it by the hash of this folder. pip and every
# shell are removed, so nothing in the image can install or run a shell. It runs
# as a user of its own, 65533, so no tool container's user owns its process.
# The image's certificate store checks the endpoint's certificate against its
# name.
FROM python:3.12-slim-trixie@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
RUN python -m compileall -q /usr/local/lib/python3.12 \
    && rm -rf /usr/local/bin/pip* /usr/local/lib/python3.12/site-packages/pip /usr/local/lib/python3.12/site-packages/pip-*.dist-info \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 serve.py /opt/knight/serve.py
USER 65533:65533
ENTRYPOINT ["/opt/knight/serve.py"]
