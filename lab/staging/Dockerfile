# The staging lab profile's front end (lab/staging/server.py, standard library only): one image in three roles, the
# edge proxy, the cache and the origin, which smugglex and the web cache scanner are checked against
# (lab/answers/staging.yaml). The first argument names the role (lab/compose.yaml command).
# Same base as lab/lure, pinned by digest; Dependabot proposes base updates (.github/dependabot.yml). No package is
# installed, and pip, ensurepip and every shell are removed (the build fails if pip or ensurepip is left), so a
# foothold in this container has neither a package manager nor a shell to work with.
FROM python:3.15-slim-trixie@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
# The https pairs' volume takes this folder's owner and mode, whichever service mounts it first (lab/compose.yaml).
RUN mkdir -m 0700 /run/https && chown 65534:65534 /run/https

RUN std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash

COPY --chmod=0555 server.py /opt/lab/server.py

USER 65534:65534
ENTRYPOINT ["/opt/lab/server.py"]
