# Knight's disguised browser crawl: headless Chromium driven by
# patchright, a Playwright driver built to show fewer of an automated
# browser's signs, through a small script (stealth.py) that opens the paths
# the operator typed on one origin. Upstream:
# https://github.com/Kaliiiiiiiiii-Vinyzu/patchright-python (Apache-2.0);
# browserforge and apify-fingerprint-datapoints (Apache-2.0) give the
# fingerprint, from the data this image holds. The Python packages are pinned
# in requirements.txt by version and hash and installed from wheels alone.
# Knight builds this locally and tags it by the hash of this folder and of
# containers/browser/browse.py, whose walls stealth.py shares and which the build
# stages beside it (src/knight/images.py STAGED).
#
# Three pinned images. The image itself is
# Microsoft's Playwright Python image that containers/browser/ builds from, pinned by the
# same index digest (v1.66.1-noble), for its fixed system packages. patchright
# 1.64.4, the newest there is, drives Chromium build 1248 (156.0.8078.4) alone,
# which that base no longer carries (it carries 1260), so a stage from the
# older Playwright image (v1.64.0-noble) gives chromium-1248 and its headless
# shell, and the base's own 1260 is removed. The 1260 in that removal is the
# base's build and moves with the base: a new base with another build fails
# the check below that 1248 alone is left. Node's own image gives node
# 24.24.0, which is moved over the one patchright's wheel ships
# (patchright/driver/node, 24.22.1), so no older node stays in the image. The
# build checks itself: that node says v24.24.0, and that the browsers folder
# holds build 1248 and no other Chromium.
#
# Chromium keeps its own sandbox on (stealth.py launches it with
# chromium_sandbox=True), so the container runs under sandbox/seccomp/browser.json.
# After the install the build removes pip, the virtualenv package and its
# wheel cache, Playwright's Firefox and WebKit builds and every shell, and
# makes the browsers folder writable by root alone, as containers/browser/ does.
FROM mcr.microsoft.com/playwright/python:v1.64.0-noble@sha256:684df257a1fa0ef3fa288239819984008f560e8f8db5b635ee9e2a50cbcd2e23 AS chromium-1248
FROM node:26.15.1-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214 AS node
FROM mcr.microsoft.com/playwright/python:v1.66.1-noble@sha256:1d5f6a9023d01cfbde83df74ac04bd7993bdde2ca3533ae78d1d06db8a2bc9f2
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
COPY requirements.txt /opt/knight/requirements.txt
COPY --from=chromium-1248 /ms-playwright/chromium-1248 /ms-playwright/chromium-1248
COPY --from=chromium-1248 /ms-playwright/chromium_headless_shell-1248 /ms-playwright/chromium_headless_shell-1248
COPY --from=node --chmod=0755 /usr/local/bin/node /opt/knight/node
RUN python3 -m pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/requirements.txt \
    && std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && mv -f /opt/knight/node "$pure/patchright/driver/node" \
    && test "$("$pure/patchright/driver/node" --version)" = v24.24.0 \
    && python -m compileall -q "$pure" \
    && rm -rf /usr/local/bin/virtualenv "$pure/virtualenv" "$pure"/virtualenv-*.dist-info /root/.cache/virtualenv \
    && rm -rf /ms-playwright/firefox-* /ms-playwright/webkit-* /ms-playwright/chromium-1260 /ms-playwright/chromium_headless_shell-1260 \
    && python -c "import os, sys; held = sorted(n for n in os.listdir('/ms-playwright') if n.startswith('chromium')); sys.exit(0 if held == ['chromium-1248', 'chromium_headless_shell-1248'] else 'the browsers folder holds ' + ', '.join(held))" \
    && chmod -R go-w /ms-playwright \
    && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 browse.py /opt/knight/browse.py
COPY --chmod=0555 stealth.py /opt/knight/stealth.py
USER 65534:65534
ENTRYPOINT ["/opt/knight/stealth.py"]
