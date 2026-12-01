# Knight's own Model Context Protocol (MCP) call client: mcp_call.py, which
# sends one tools/call of list_invoices with the page and page size the
# profile types, only after its own tools/list check passes, declares no
# client capability, and prints counts, hashes and closed words.
# Standard library only, so nothing is installed. Base pinned by digest, the
# same one the replay tool, the crawler, the OSINT fetcher and the MCP fuzz
# client use, so one pin serves them all. Knight builds this locally and tags
# it by the hash of this folder. pip, ensurepip and every shell are removed,
# and the build fails if pip or ensurepip is left.
FROM python:3.12-slim-trixie@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
RUN std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && python -m compileall -q "$std" \
    && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 mcp_call.py /opt/knight/
USER 65534:65534
ENTRYPOINT ["/opt/knight/mcp_call.py"]
