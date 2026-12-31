# sqlmap for the web lane, built on the user's own machine: the source of the commit tagged 1.10.12, unchanged, and Knight's
# wrapper scan.py, which builds the one detection command Knight allows and prints what sqlmap prints.
# Upstream: https://github.com/sqlmapproject/sqlmap (GPL-2.0-or-later, with upstream's own reading of a derived work).
#
# Knight ships neither sqlmap nor this image. Upstream signs no release (config/supply/trust.yaml), so the folder is held by its
# pins alone: the source tarball is fetched by one ADD --checksum line whose address and SHA-256 are the artifact of
# tool.lock, which the Docker build checks before a byte enters the image; no RUN line fetches anything, and every RUN runs
# with --network=none. sqlmap needs no Python package of its own. Nothing is fetched at run time.
FROM python:3.15-slim-trixie@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f AS unpack
ADD --checksum=sha256:b4d96de72760120d9b82f9bf293d69a019159bd60d41f346a7d6d4a709d3ba68 https://codeload.github.com/sqlmapproject/sqlmap/legacy.tar.gz/0e3c13741aecc42dce4536d8a11d832c074d0fb5 /tmp/sqlmap.tar.gz
RUN --network=none ["/bin/sh", "-c", "mkdir -p /out && tar --no-same-owner --no-same-permissions --strip-components=1 -xzf /tmp/sqlmap.tar.gz -C /out && chmod -R a=rX /out"]

# The image Knight runs: the same base, standard library only, with pip, ensurepip and every shell removed.
FROM python:3.15-slim-trixie@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
COPY --from=unpack /out /opt/sqlmap
RUN --network=none std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" && python -m compileall -q "$std" && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 scan.py /opt/knight/scan.py
USER 65534:65534
ENTRYPOINT ["/opt/knight/scan.py"]
