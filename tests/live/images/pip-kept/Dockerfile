# A live fixture for tests/test_tools.py: the Python base the six Python images use, with no cleanup
# and no guard, so pip, ensurepip, its bundled pip wheel and the shells are all still in it, and one more pip wheel
# is planted under /root, a folder only root can read. The probe the six images pass must report each of them here,
# which shows it can see what it guards against. Never built by Knight.
FROM python:3.12-slim-trixie@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159
RUN mkdir -p /root/.cache && cp /usr/local/lib/python3.12/ensurepip/_bundled/pip-*.whl /root/.cache/pip-0-py3-none-any.whl
