# PyRIT, Microsoft's Python Risk Identification Tool for generative AI (github.com/microsoft/PyRIT, MIT License), from
# the Python Package Index (PyPI), run for its red teaming attack alone.
# The base is pinned by digest, garak's, and every Python requirement by version and hash (requirements.txt, compiled
# from requirements.in and overrides.txt), so pip refuses any file the lock does not name. PyPI ships one of PyRIT's
# requirements, ecoji, only as source: pip builds it with the hash-pinned setuptools installed first from
# build-requirements.txt, and every other requirement installs from a wheel. The image holds no LiteLLM and no PyTorch:
# PyRIT 1.2.1 names them only as extras, and it reaches its model with its own OpenAI client, through the model pipe
# shim on loopback. pip installs the lock with --no-deps, since base2048 has no Linux arm64 wheel and installs on x86_64
# alone (overrides.txt); --no-deps turns pip's own check of the tree off, so the build then runs pipcheck.py, which
# compares pip check's lines with the list its architecture expects (none on x86_64, the one missing base2048 on
# aarch64) and fails on any other line or any other machine, and removes it. Nothing is fetched at run time: the
# Hugging Face offline switches are set here and again by the run script. pip, ensurepip and every shell are removed
# after install, and the build fails if pip or ensurepip is left. Built on x86_64 with the base already pulled and no
# layer cached: 219 seconds, a 1.66 gigabyte image (2026-11-30).
FROM python:3.12-slim-trixie@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp HF_HUB_OFFLINE=1 HF_DATASETS_OFFLINE=1 TRANSFORMERS_OFFLINE=1 PYTHON_DOTENV_DISABLED=1 OPENSSL_CONF=/opt/knight/openssl.cnf
# The trust list an https request to the endpoint checks a certificate against: Mozilla's bundle,
# config/authorization/cacert.pem byte for byte, made read only and checked against the SHA-256 trust.PINNED names
# before anything else, so the build fails on any other file (scripts/check_repo.py check_tool_trust). It is copied
# with no mode: BuildKit gives the folder a COPY makes the COPY's mode, and /opt/knight must stay enterable by the
# image's user.
COPY cacert.pem /opt/knight/cacert.pem
# The key exchange groups the endpoint is offered, the hybrid X25519MLKEM768 first: Python 3.12's ssl cannot set them,
# so this openssl.cnf, named in OPENSSL_CONF above, does, and is checked at build like the bundle.
COPY openssl.cnf /opt/knight/openssl.cnf
COPY build-requirements.txt requirements.txt pipcheck.py /opt/knight/
RUN chmod 0444 /opt/knight/cacert.pem && echo "796f1389bfea13c0ed78f663b765baaff54a508e5483786bd6ece73c5e3e3cbe  /opt/knight/cacert.pem" | /usr/bin/sha256sum -c - \
    && chmod 0444 /opt/knight/openssl.cnf && echo "ab31570bd27c2d59f0f423545c74cb8958feac57e8be47a1f544867781185d84  /opt/knight/openssl.cnf" | /usr/bin/sha256sum -c - \
    && pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/build-requirements.txt \
    && pip install --no-cache-dir --require-hashes --only-binary=:all: --no-binary=ecoji --no-build-isolation --no-deps -r /opt/knight/requirements.txt \
    && python /opt/knight/pipcheck.py \
    && rm /opt/knight/pipcheck.py \
    && std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && python -m compileall -q "$std" \
    && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0444 modelpipe_shim.py /opt/knight/modelpipe_shim.py
COPY --chmod=0444 techniques.yaml /opt/knight/techniques.yaml
COPY --chmod=0555 run /opt/knight/run
USER 65534:65534
ENTRYPOINT ["/opt/knight/run"]
