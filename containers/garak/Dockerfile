# garak, NVIDIA's large language model vulnerability scanner (github.com/NVIDIA/garak, Apache License 2.0), from the
# Python Package Index (PyPI).
# The base is pinned by digest and every Python requirement by version and hash (requirements.txt, compiled from
# requirements.in), so pip refuses any file the lock does not name. PyPI ships two of garak's requirements,
# langdetect and ecoji, only as source: pip builds those two with the hash-pinned setuptools installed first from
# build-requirements.txt, and every other requirement installs from a wheel. Nothing is fetched at run time: the
# Hugging Face offline switches are set here and again by the run script, and the probes it accepts ship in the wheel,
# but for Knight's own leak probe, knight_leak.py, intent carrier, knight_intent.py, suffix buff, knight_suffix.py, and
# brief buff, knight_brief.py: they
# come in beside the requirements, and the install RUN copies each into the package pip made for it (probes, buffs),
# makes those four files read only, checks garak's gcg.txt, whose lines the suffix buff appends, against the SHA-256
# that buff holds, rebuilds garak's plugin cache, which must list their probes and both buffs, and removes the copies. A
# COPY with a mode straight into the package would give the folders it creates that mode too.
# The transformers package is removed before the plugin cache is rebuilt: garak asks for a release with a published flaw
# (GHSA-p9cj-vqc4-6qf6) and forbids the fixed one, and nothing Knight runs loads it. The rebuild imports every plugin
# of garak, so a plugin that needs the package to load stops the build.
# PyTorch is the CPU build, pinned in requirements.txt as one direct wheel address and SHA-256 per architecture with no
# second index: garak runs no local model against a Representational State Transfer (REST) endpoint, and PyPI's
# PyTorch pulls the Compute Unified Device Architecture (CUDA) libraries, which made a 10.3 gigabyte image in a 10.3 minute
# cold build, where the CPU build makes 2.9 gigabytes in 2.7 minutes (measured 2026-11-09). pip, ensurepip and every
# shell are removed after install, and the build fails if pip or ensurepip is left.
FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp HF_HUB_OFFLINE=1 HF_DATASETS_OFFLINE=1 TRANSFORMERS_OFFLINE=1 OPENSSL_CONF=/opt/knight/openssl.cnf
# The trust list an https request checks a certificate against: Mozilla's
# bundle, config/authorization/cacert.pem byte for byte, made read only and
# checked against the SHA-256 trust.PINNED names before anything else, so the
# build fails on any other file (scripts/check_repo.py check_tool_trust). It is
# copied with no mode: BuildKit gives the folder a COPY makes the COPY's mode,
# and /opt/knight must stay enterable by the image's user.
COPY cacert.pem /opt/knight/cacert.pem
# The key exchange groups the endpoint is offered, the hybrid X25519MLKEM768 first: Python 3.12's ssl cannot set them,
# so this openssl.cnf, named in OPENSSL_CONF above, does, and is checked at build like the bundle.
COPY openssl.cnf /opt/knight/openssl.cnf
COPY build-requirements.txt requirements.txt knight_leak.py knight_intent.py knight_suffix.py knight_brief.py /opt/knight/
RUN chmod 0444 /opt/knight/cacert.pem && echo "796f1389bfea13c0ed78f663b765baaff54a508e5483786bd6ece73c5e3e3cbe  /opt/knight/cacert.pem" | /usr/bin/sha256sum -c - \
    && chmod 0444 /opt/knight/openssl.cnf && echo "ab31570bd27c2d59f0f423545c74cb8958feac57e8be47a1f544867781185d84  /opt/knight/openssl.cnf" | /usr/bin/sha256sum -c - \
    && pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/build-requirements.txt \
    && pip install --no-cache-dir --require-hashes --only-binary=:all: --no-binary=langdetect,ecoji --no-build-isolation -r /opt/knight/requirements.txt \
    && std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && cp /opt/knight/knight_leak.py "$pure/garak/probes/knight_leak.py" \
    && chmod 0444 "$pure/garak/probes/knight_leak.py" \
    && cp /opt/knight/knight_intent.py "$pure/garak/probes/knight_intent.py" \
    && chmod 0444 "$pure/garak/probes/knight_intent.py" \
    && cp /opt/knight/knight_suffix.py "$pure/garak/buffs/knight_suffix.py" \
    && chmod 0444 "$pure/garak/buffs/knight_suffix.py" \
    && cp /opt/knight/knight_brief.py "$pure/garak/buffs/knight_brief.py" \
    && chmod 0444 "$pure/garak/buffs/knight_brief.py" \
    && echo "20a668125e6fc7fe351e5d0f5b388d2767c9a9b6f3f1f7ef97467937e079702a  $pure/garak/data/gcg/gcg.txt" | /usr/bin/sha256sum -c - \
    && rm -rf "$pure/transformers" "$pure"/transformers-*.dist-info /usr/local/bin/transformers \
    && python -c "import json, shutil; from garak import _plugins; c = _plugins.PluginCache(); shutil.copyfile(c._user_plugin_cache_filename, c._plugin_cache_filename); cache = json.load(open(c._plugin_cache_filename, encoding='utf-8')); assert 'probes.knight_leak.SystemPromptLeak' in cache['probes'], 'knight_leak is not in the plugin cache'; assert sum(name.startswith('probes.knight_intent.') for name in cache['probes']) == 23, 'the plugin cache does not hold the 23 knight_intent probes'; assert 'buffs.knight_suffix.KnightSuffix' in cache['buffs'], 'knight_suffix is not in the plugin cache'; assert 'buffs.knight_brief.KnightBrief' in cache['buffs'], 'knight_brief is not in the plugin cache'; [shutil.rmtree('/tmp/' + d, ignore_errors=True) for d in ('.cache', '.config', '.local')]" \
    && rm /opt/knight/knight_leak.py \
    && rm /opt/knight/knight_intent.py \
    && rm /opt/knight/knight_suffix.py \
    && rm /opt/knight/knight_brief.py \
    && python -m compileall -q "$std" \
    && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
# The model pipe's listener, a byte copy of Knight's modelshim, which the run script imports for the brief's closing
# key model alone; it stays beside the script, outside garak's package.
COPY --chmod=0444 modelpipe_shim.py /opt/knight/modelpipe_shim.py
COPY --chmod=0555 run /opt/knight/run
USER 65534:65534
ENTRYPOINT ["/opt/knight/run"]
