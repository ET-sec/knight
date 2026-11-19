# A live fixture for tests/test_tools.py: the guard every Python image runs (PIP_GUARD in
# scripts/check_repo.py, word for word), after a cleanup aimed at another Python minor, the way a grouped dependabot
# update once left six images. It removes neither pip nor ensurepip, so the build must fail at the guard;
# the test also drops the guard line from a copy and shows that copy builds green. Never built by Knight.
FROM python:3.12-slim-trixie@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159
RUN rm -rf /usr/local/bin/pip* /usr/local/lib/python3.15/site-packages/pip /usr/local/lib/python3.15/ensurepip \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
