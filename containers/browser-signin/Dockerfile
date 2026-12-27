# Knight's signed-in browser: headless Chromium driven by Playwright through
# one small script (workflow.py) that signs in as one test account of the
# signed scope and runs a person's typed steps, over http and behind the
# recording relay alone. Its own image, not containers/browser/'s:
# the client that carries a password ships the pinned trust bundle and holds
# no switch that ignores a certificate error, and containers/browser/ has one for its
# https targets. The base is the one containers/browser/Dockerfile builds from, held
# equal by scripts/check_repo.py check_extra_builds, and requirements.txt is
# containers/browser/requirements.txt byte for byte. It holds no tool.lock: containers/browser/'s
# is the one lock of the tool. Knight builds this locally and tags it by the
# hash of this folder.
#
# browse.py and apimap.py are the parts of containers/browser/'s two files workflow.py
# stands on, word for word (tests/test_browser_signin.py). What the build
# removes and why is told in containers/browser/Dockerfile, whose steps these are, after
# the bundle's check. Chromium keeps its own sandbox on, so the container
# runs under sandbox/seccomp/browser.json.
FROM mcr.microsoft.com/playwright/python:v1.66.1-noble@sha256:1d5f6a9023d01cfbde83df74ac04bd7993bdde2ca3533ae78d1d06db8a2bc9f2
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
# The trust list an https request would check a certificate against: Mozilla's
# bundle, config/authorization/cacert.pem byte for byte, made read only and
# checked against the SHA-256 trust.PINNED names before anything else, so the
# build fails on any other file (scripts/check_repo.py check_tool_trust). It is
# copied with no mode: BuildKit gives the folder a COPY makes the COPY's mode,
# and /opt/knight must stay enterable by the image's user. Nothing reads it
# yet, since this image speaks http alone (LIMITATIONS.md).
COPY cacert.pem /opt/knight/cacert.pem
COPY requirements.txt /opt/knight/requirements.txt
RUN chmod 0444 /opt/knight/cacert.pem && echo "796f1389bfea13c0ed78f663b765baaff54a508e5483786bd6ece73c5e3e3cbe  /opt/knight/cacert.pem" | /usr/bin/sha256sum -c - \
    && python3 -m pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/requirements.txt \
    && std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && python -m compileall -q "$pure" \
    && rm -rf /usr/local/bin/virtualenv "$pure/virtualenv" "$pure"/virtualenv-*.dist-info /root/.cache/virtualenv \
    && rm -rf /ms-playwright/firefox-* /ms-playwright/webkit-* \
    && chmod -R go-w /ms-playwright \
    && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 browse.py apimap.py workflow.py /opt/knight/
USER 65534:65534
ENTRYPOINT ["/opt/knight/workflow.py"]
