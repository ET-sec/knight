# Knight's own reader of one GitHub organization: github_org.py, which sends
# two GETs to api.github.com for the settings of the organization the signed
# scope names, and github_repos.py, which reads by the same code what protects
# the default branch of each of its repositories. Each takes the account's
# token once from standard input, prints named fields alone and changes
# nothing on GitHub. A profile's `binary` names the one a call runs.
# Standard library only, so nothing is installed. Base pinned by digest, the
# Python 3.15 one the replay tool, the crawler, the canary tool and mcp-call
# use, so one pin serves them. Knight builds this locally and tags it by the
# hash of this folder. pip, ensurepip and every shell are removed, and the
# build fails if pip or ensurepip is left.
FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
# The trust list an https request checks a certificate against: Mozilla's
# bundle, config/authorization/cacert.pem byte for byte, made read only and
# checked against the SHA-256 trust.PINNED names before anything else, so the
# build fails on any other file (scripts/check_repo.py check_tool_trust). It is
# copied with no mode: BuildKit gives the folder a COPY makes the COPY's mode,
# and /opt/knight must stay enterable by the image's user.
COPY cacert.pem /opt/knight/cacert.pem
RUN chmod 0444 /opt/knight/cacert.pem && echo "796f1389bfea13c0ed78f663b765baaff54a508e5483786bd6ece73c5e3e3cbe  /opt/knight/cacert.pem" | /usr/bin/sha256sum -c - \
    && std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && python -m compileall -q "$std" \
    && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 github_org.py github_repos.py /opt/knight/
USER 65534:65534
ENTRYPOINT ["/opt/knight/github_org.py"]
