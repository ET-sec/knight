# Knight's browser: headless Chromium driven by Playwright through a small
# script (browse.py) that runs a typed step list, open, click and capture,
# against one origin. Upstream: https://github.com/microsoft/playwright-python
# (Apache-2.0). The base is Playwright's own Python image for the same
# release, which carries the Chromium build that release drives, pinned by
# its multi-platform index digest; the Python packages are pinned in
# requirements.txt by version and hash. Knight builds this locally and tags
# it by the hash of this folder.
#
# Chromium keeps its own sandbox on (browse.py launches it with
# chromium_sandbox=True), so the container runs under sandbox/seccomp/browser.json,
# Docker's default plus the namespace calls that sandbox makes. After the
# install the build removes pip, the virtualenv package the base leaves
# beside it and the wheel cache it left in /root/.cache/virtualenv (both carry
# pip wheels, which main's pip guard found), Playwright's Firefox and
# WebKit builds, which nothing here runs, and every shell, and makes the
# browsers folder, which the base leaves writable to all, writable by root
# alone. Chromium, its headless shell and ffmpeg stay.
FROM mcr.microsoft.com/playwright/python:v1.66.1-noble@sha256:1d5f6a9023d01cfbde83df74ac04bd7993bdde2ca3533ae78d1d06db8a2bc9f2
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
COPY requirements.txt /opt/knight/requirements.txt
RUN python3 -m pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/requirements.txt \
    && std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && python -m compileall -q "$pure" \
    && rm -rf /usr/local/bin/virtualenv "$pure/virtualenv" "$pure"/virtualenv-*.dist-info /root/.cache/virtualenv \
    && rm -rf /ms-playwright/firefox-* /ms-playwright/webkit-* \
    && chmod -R go-w /ms-playwright \
    && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 browse.py apimap.py /opt/knight/
USER 65534:65534
ENTRYPOINT ["/opt/knight/browse.py"]
