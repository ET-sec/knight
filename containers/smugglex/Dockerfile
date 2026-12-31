# smugglex for the web lane, built by Knight: hahwul's request smuggling checker, release v0.4.0, and Knight's wrapper
# smuggle.py, which runs the one command line Knight allows once for each check and joins the reports into one.
# Upstream: https://github.com/hahwul/smugglex (MIT).
#
# smugglex signs no release (config/supply/trust.yaml), so the folder is held by its pins alone: both release
# tarballs are fetched by ADD --checksum lines whose address and SHA-256 are the artifacts of tool.lock, which the
# Docker build checks before a byte enters the image and supply.pin_problems holds to the lock (_checked_adds); no RUN
# line fetches anything (_fetches); both stages build from one base pinned by the digest of its multi-platform index.
# Every RUN step runs with --network=none, so no step can fetch whatever its command names. Nothing is fetched at run
# time. A release tarball holds one file, smugglex-v0.4.0-linux-<arch>/smugglex, a binary linked against glibc, which
# the Debian trixie base provides.
#
# linux/amd64 and linux/arm64. BuildKit fetches both tarballs and the unpack step takes the one for the platform it
# builds; any other platform stops at the step below with one fixed line.
FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS unpack
ARG TARGETARCH
ADD --checksum=sha256:6469aa6bebee8616678aaca7157322b70797691e40667e4bd2e1fec4d56d75ea https://github.com/hahwul/smugglex/releases/download/v0.4.0/smugglex-v0.4.0-linux-x86_64.tar.gz /tmp/smugglex-v0.4.0-linux-x86_64.tar.gz
ADD --checksum=sha256:d1acd0be6b3da24fbad1cb5159309963aeed5eee518146fba3fd6d180257d004 https://github.com/hahwul/smugglex/releases/download/v0.4.0/smugglex-v0.4.0-linux-aarch64.tar.gz /tmp/smugglex-v0.4.0-linux-aarch64.tar.gz
RUN --network=none ["/bin/sh", "-c", "case \"$TARGETARCH\" in amd64) a=x86_64;; arm64) a=aarch64;; *) echo 'smugglex builds for linux/amd64 and linux/arm64 only' >&2; exit 1;; esac; mkdir -p /out && tar --no-same-owner -xzf \"/tmp/smugglex-v0.4.0-linux-$a.tar.gz\" -C /tmp && install -m 0555 \"/tmp/smugglex-v0.4.0-linux-$a/smugglex\" /out/smugglex.bin"]

# The image Knight runs: the same base, standard library only, so nothing is installed. pip, ensurepip and every shell
# are removed, and the build fails if pip or ensurepip is left. The cleanup runs after the binary is copied in, so it
# is the last step that changes the base (scripts/check_repo.py check_python_cleanup).
FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
# The name it leaves the first stage under has an extension, so the trust check reads it as one file, not a folder.
COPY --from=unpack /out/smugglex.bin /opt/knight/bin/smugglex
# The trust list tlspipe.py checks a target's certificate against: Mozilla's bundle, config/authorization/cacert.pem
# byte for byte, made read only and checked against the SHA-256 trust.PINNED names before the cleanup
# (scripts/check_repo.py check_tool_trust). It is copied with no mode, as containers/signin/Dockerfile says why.
COPY cacert.pem /opt/knight/cacert.pem
RUN --network=none chmod 0444 /opt/knight/cacert.pem && echo "796f1389bfea13c0ed78f663b765baaff54a508e5483786bd6ece73c5e3e3cbe  /opt/knight/cacert.pem" | /usr/bin/sha256sum -c - && std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" && python -m compileall -q "$std" && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
# A fixed mode whatever the builder's umask: read and run, never written, by any user.
COPY --chmod=0555 smuggle.py /opt/knight/smuggle.py
# Knight's pipe, which smuggle.py starts for each check: it holds the signed rate and over https checks the target's certificate,
# neither of which smugglex can do. containers/wcvs/ holds the same file, and a test holds the two equal.
COPY --chmod=0555 tlspipe.py /opt/knight/tlspipe.py
# Whether the cache keeps the run's pages from the site's visitors, which smuggle.py looks at before, during and after the run.
# containers/wcvs/ holds the same file, and a test holds the two equal.
COPY --chmod=0555 visitor.py /opt/knight/visitor.py
USER 65534:65534
ENTRYPOINT ["/opt/knight/smuggle.py"]
