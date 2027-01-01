# graphql-cop for the web lane, built by Knight: dolevf's GraphQL checks at the commit tagged 1.16, and Knight's wrapper
# ask.py, which calls eight of its checks and sends every request itself.
# Upstream: https://github.com/dolevf/graphql-cop (MIT).
#
# graphql-cop signs no release (config/supply/trust.yaml), so the folder is held by its pins alone: the source tarball is
# fetched by one ADD --checksum line whose address and SHA-256 are the artifact of tool.lock, which the Docker build checks
# before a byte enters the image; no RUN line fetches anything, and every RUN runs with --network=none. Its four Python
# packages are not installed: ask.py stands in for the two its checks import. Nothing is fetched at run time.
FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS unpack
ADD --checksum=sha256:e7592683f05302572a4c814828cd9836f9de48e63146e033cfad2ca23fb06392 https://codeload.github.com/dolevf/graphql-cop/legacy.tar.gz/2b7e086efae672f28b419c7fcdfe6b48d846c9dc /tmp/graphql-cop.tar.gz
RUN --network=none ["/bin/sh", "-c", "mkdir -p /out && tar --no-same-owner --no-same-permissions --strip-components=1 -xzf /tmp/graphql-cop.tar.gz -C /out && rm -rf /out/static /out/Dockerfile /out/.gitignore && chmod -R a=rX /out"]

# The image Knight runs: the same base, standard library only, with pip, ensurepip and every shell removed.
FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
COPY --from=unpack /out /opt/graphql-cop
RUN --network=none std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" && python -m compileall -q "$std" && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 ask.py /opt/knight/ask.py
USER 65534:65534
ENTRYPOINT ["/opt/knight/ask.py"]
