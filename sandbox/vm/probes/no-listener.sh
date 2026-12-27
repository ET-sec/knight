#!/bin/sh
# knight-net probe no-listener, run as root in the guest by sandbox/vm/knight-net.sh probe: it
# holds guest listeners, TCP on 127.0.0.1, ::1 and 0.0.0.0 and UDP on 127.0.0.1, on four
# ports of its own and on the two found exposed on 2026-10-23 (another local gateway
# on 17890, Ollama on 11434), while the live test checks on the Mac that none of them
# became a Mac listener and that the host agent's log shows Lima ignoring each one.
# Exit 0 says every listener bound and was held; the wrapper prints only pass or fail.
set -u
command -v python3 >/dev/null 2>&1 || exit 1
exec python3 - <<'PY'
import socket
import sys
import time

LISTENERS = [
    (socket.AF_INET, socket.SOCK_STREAM, "127.0.0.1", 47811), (socket.AF_INET, socket.SOCK_DGRAM, "127.0.0.1", 47812),
    (socket.AF_INET6, socket.SOCK_STREAM, "::1", 47813), (socket.AF_INET, socket.SOCK_STREAM, "0.0.0.0", 47814),
    (socket.AF_INET, socket.SOCK_STREAM, "127.0.0.1", 17890), (socket.AF_INET, socket.SOCK_STREAM, "127.0.0.1", 11434)]
held = []
for family, kind, host, port in LISTENERS:
    s = socket.socket(family, kind)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((host, port))
        if kind == socket.SOCK_STREAM:
            s.listen()
    except OSError:
        sys.exit(1)
    held.append(s)
time.sleep(25)
sys.exit(0)
PY
