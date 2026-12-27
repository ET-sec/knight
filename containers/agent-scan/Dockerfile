# Snyk Agent Scan (snyk-agent-scan on the Python Package Index (PyPI), github.com/snyk/agent-scan, Apache License 2.0),
# the catalog's mcp-scan, a scanner of Model Context Protocol (MCP) servers.
# The base is pinned by digest and every Python requirement by version and hash (requirements.txt, compiled from
# requirements.in), so pip refuses any file the lock does not name, and every requirement installs from a wheel.
# The run script takes four typed arguments, and a fifth, --server-name, over https, and runs the tool's inspect mode
# on one network server; it can name no
# other mode, no config file and none of the flags that reach Snyk's service. Nothing is fetched at run time.
# The MCP library's stdio client, which would start a server entry as a child process, is replaced with the committed
# stub stdio_stub.py, whose client raises. The tool's own MCP client, agent_scan/mcp_client.py, is replaced with the
# committed mcp_client.py: a failed tools/list is the server's error, never an empty list, and a network server is asked
# at exactly the address given, over Streamable HTTP, once, with no redirect followed, the MCP library's same-origin
# ones included. mcp_client.patch is its diff from the 0.6.11 file, and the image does not take it.
# Both committed files are copied to /opt/knight/patch/, which stays in the image, and from there over the installed
# files in the site-packages folder sysconfig names (purelib), so no line names the Python minor. Each installed file
# must already be there (test -f), so a base or package layout that moved fails the build instead of writing a file
# nothing imports. Each replaced file's old bytecode is removed, and the compile that follows writes the new file's.
# pip, ensurepip and every shell are removed after install, and the build fails if pip or ensurepip is left.
FROM python:3.12-slim-trixie@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
ENV HOME=/tmp USER=nobody LOGNAME=nobody PYTHONDONTWRITEBYTECODE=1 OPENSSL_CONF=/opt/knight/openssl.cnf
COPY requirements.txt /opt/knight/requirements.txt
# The trust list an https server's certificate is checked against, Mozilla's bundle (config/authorization/cacert.pem
# byte for byte), and the key exchange group order, the hybrid X25519MLKEM768 first, which Python 3.12's ssl cannot
# set: each made read only and checked against its SHA-256 before anything is installed
# (scripts/check_repo.py check_tool_trust), and the bundle once more where the cleanup RUN starts, as the other https
# images check it in theirs. Each is copied with no mode, so /opt/knight stays enterable.
COPY cacert.pem /opt/knight/cacert.pem
COPY openssl.cnf /opt/knight/openssl.cnf
RUN chmod 0444 /opt/knight/cacert.pem && echo "796f1389bfea13c0ed78f663b765baaff54a508e5483786bd6ece73c5e3e3cbe  /opt/knight/cacert.pem" | /usr/bin/sha256sum -c - \
    && chmod 0444 /opt/knight/openssl.cnf && echo "ab31570bd27c2d59f0f423545c74cb8958feac57e8be47a1f544867781185d84  /opt/knight/openssl.cnf" | /usr/bin/sha256sum -c - \
    && pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/requirements.txt
COPY mcp_client.py stdio_stub.py /opt/knight/patch/
RUN pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && test -f "$pure/agent_scan/mcp_client.py" \
    && test -f "$pure/mcp/client/stdio/__init__.py" \
    && cp /opt/knight/patch/mcp_client.py "$pure/agent_scan/mcp_client.py" \
    && cp /opt/knight/patch/stdio_stub.py "$pure/mcp/client/stdio/__init__.py" \
    && rm -f "$pure"/agent_scan/__pycache__/mcp_client.*.pyc "$pure"/mcp/client/stdio/__pycache__/__init__.*.pyc
RUN chmod 0444 /opt/knight/cacert.pem && echo "796f1389bfea13c0ed78f663b765baaff54a508e5483786bd6ece73c5e3e3cbe  /opt/knight/cacert.pem" | /usr/bin/sha256sum -c - \
    && std="$(python -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" \
    && pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && python -m compileall -q "$std" \
    && rm -rf /usr/local/bin/pip* "$pure/pip" "$pure"/pip-*.dist-info "$std/ensurepip" \
    && python -c "import importlib.util, os, sys; left = [m for m in ('pip', 'ensurepip') if importlib.util.find_spec(m)] + sorted(os.path.join(d, f) for d, ds, fs in os.walk('/') if d.split('/')[1] not in ('dev', 'proc', 'sys') for f in fs + ds if (f.startswith('pip-') and f.endswith(('.whl', '.dist-info'))) or (d == '/usr/local/bin' and f.startswith('pip'))); sys.exit('pip remains in the image: ' + ', '.join(left) if left else 0)" \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash
COPY --chmod=0555 run /opt/knight/run
USER 65534:65534
ENTRYPOINT ["/opt/knight/run"]
