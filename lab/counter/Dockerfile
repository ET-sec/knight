# The lab's counting service (lab/counter/counter.py), for the live crash point tests.
# Same base as lab/lure, pinned by digest; Dependabot proposes base updates (.github/dependabot.yml).
FROM python:3.12-slim-trixie@sha256:a6e34c598f2467ed0e9a8d349809fcd8b5c603269512df273a0bb1784edc11b1

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp

# Nothing to install; the service needs only the standard library. pip and the shells go, so a foothold in this
# container has neither a package manager nor a shell to work with.
RUN rm -rf /usr/local/bin/pip* /usr/local/lib/python3.12/site-packages/pip /usr/local/lib/python3.12/site-packages/pip-*.dist-info \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash

COPY --chmod=0555 counter.py /opt/lab/counter.py

USER 65534:65534
ENTRYPOINT ["/opt/lab/counter.py"]
