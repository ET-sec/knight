# The api lab profile's practice API (lab/apishop/server.py, standard library only): apishop, the target of ZAP's API
# scan, with one weak and one clean operation for each methods word and for GraphQL, and two single-use redeem actions,
# the race profile's target (lab/answers/api.yaml).
# Same base as lab/lure, pinned by digest; Dependabot proposes base updates (.github/dependabot.yml). No package is
# installed, and pip, ensurepip and every shell are removed (the build fails if pip or ensurepip is left), so a
# foothold in this container has neither a package manager nor a shell to work with.
FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp

RUN std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash

COPY --chmod=0555 server.py /opt/lab/server.py

USER 65534:65534
ENTRYPOINT ["/opt/lab/server.py"]
