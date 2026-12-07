# Knight's own Model Context Protocol (MCP) client: client.py, which sends the
# list methods only and declares no client capability, checks.py, the checks
# built on it, and fuzz.py, the entry that takes typed arguments and prints
# hashes, counts and closed words.
# Standard library only, so nothing is installed. Base pinned by digest, the
# Python 3.15 one the replay tool, the crawler, the canary tool and the MCP call
# client use, so one pin serves them: its ssl sets the key exchange groups
# (set_groups) and says which one a handshake agreed (SSLSocket.group), which
# 3.12's cannot. Knight builds this locally and tags it by the hash
# of this folder. pip, ensurepip and every shell are removed, and the build
# fails if pip or ensurepip is left.
FROM python:3.15-slim-trixie@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
# The trust list an https request checks a certificate against: Mozilla's
# bundle, config/authorization/cacert.pem byte for byte, made read only and
# checked against the SHA-256 trust.PINNED names before anything else, so the
# build fails on any other file (scripts/check_repo.py check_tool_trust). It is
# copied with no mode: BuildKit gives the folder a COPY makes the COPY's mode,
# and /opt/knight must stay enterable by the image's user.
COPY cacert.pem /opt/knight/cacert.pem
RUN chmod 0444 /opt/knight/cacert.pem && echo "796f1389bfea13c0ed78f663b765baaff54a508e5483786bd6ece73c5e3e3cbe  /opt/knight/cacert.pem" | /usr/bin/sha256sum -c - \
    && std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && python -m compileall -q "$std" \
    && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 checks.py client.py fuzz.py /opt/knight/
USER 65534:65534
ENTRYPOINT ["/opt/knight/fuzz.py"]
