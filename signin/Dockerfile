# Knight's sign-in tool: one small script (signin.py) that signs in as one
# test account of the practice lab the signed scope lists, on the one address
# and port the gate approved, and prints statuses and hashes alone. It was the
# replay tool's sign-in mode until the client that carries a credential got an
# image of its own. Standard library only, so nothing is
# installed. Base pinned by digest: python:3.15-slim-trixie as the registry
# served it on 2026-12-10 (Python 3.15.3), the digest the replay tool, the
# crawler and the MCP call client pin too. This pin once stayed on an older
# digest when theirs moved, so a test holds it to this one by name
# (tests/test_check_python_cleanup.py). Knight builds this
# locally and tags it by the hash of this folder. pip, ensurepip and every
# shell are removed, and the build fails if pip or ensurepip is left.
FROM python:3.15-slim-trixie@sha256:41ffdbb4535cfbbf0217721cee1e491b961b3e72f2bd53b5504317a11f3ad381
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
COPY --chmod=0555 signin.py /opt/knight/
USER 65534:65534
ENTRYPOINT ["/opt/knight/signin.py"]
