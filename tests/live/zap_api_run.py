"""ZAP's API scan in the built zap-active image, for tests/live/test_zap_api_live.py.

The test starts the image in the network namespace of Knight's egress guard with this script as the entrypoint, and
writes one API definition on the container's stdin. The script reads it whole, pins it by its SHA-256 as the harness
does, and hands it to containers/zap-active/active.py's main on stdin with the api plan and the words it was given, as the
in-image wrapper hands an input member over. It prints one JSON line: active.py's exit code, its summary line, the
tail of what it wrote to stderr, and each alert of its report as plugin id, method and URI.

Usage: zap_api_run.py host address port kind format base_path methods values scan_minutes
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import sys


# Where the image keeps active.py; a unit test points it at a stand-in.
ACTIVE = "/opt/knight/active.py"


def alerts(report: bytes) -> list[list[str]]:
    """Each alert instance of ZAP's traditional JSON report as [plugin id, method, uri]; none when there is no report."""
    # The wrapper's last line is its own count of the requests, no part of the report (parse.split_count, which this image lacks).
    kept = [line for line in report.splitlines() if not line.startswith(b'{"knight-requests":')]
    if not kept:
        return []
    doc = json.loads(b"\n".join(kept))
    return [[str(alert.get("pluginid")), str(instance.get("method")), str(instance.get("uri"))]
            for site in doc.get("site") or [] for alert in site.get("alerts") or [] for instance in alert.get("instances") or []]


def main(host: str, address: str, port: str, kind: str, fmt: str, base_path: str, methods: str, values: str, scan_minutes: str) -> None:
    data = sys.stdin.buffer.read()
    spec = importlib.util.spec_from_file_location("active", ACTIVE)
    assert spec is not None and spec.loader is not None
    active = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(active)
    out = io.BytesIO()
    # The wrapper is held to the end: dropping it closes `out`, so the report is read from it first.
    wrapper = io.TextIOWrapper(out)
    real_stdout, real_stderr, real_stdin = sys.stdout, sys.stderr, sys.stdin
    sys.stdout, sys.stderr = wrapper, io.StringIO()
    sys.stdin = io.TextIOWrapper(io.BytesIO(data))
    try:
        rc = active.main(["--address", address, "--host", host, "--port", port, "--scheme", "http", "--rate", "10", "--scan-minutes", scan_minutes,
                          "--policy", "lab-1", "--plan", "api", "--definition-sha256", hashlib.sha256(data).hexdigest(), "--api-kind", kind,
                          "--api-format", fmt, "--api-base-path", base_path, "--api-methods", methods, "--api-values", values])
    finally:
        wrapper.flush()
        report = out.getvalue()
        err = sys.stderr.getvalue()
        sys.stdout, sys.stderr, sys.stdin = real_stdout, real_stderr, real_stdin
    summary = None
    for line in err.splitlines():
        if line.startswith("{"):
            summary = json.loads(line)
    print(json.dumps({"rc": rc, "summary": summary, "stderr": err[-3000:], "alerts": alerts(report) if rc == 0 else []}))


if __name__ == "__main__":
    if len(sys.argv) != 10:
        print(__doc__.rsplit("Usage: ", 1)[1].strip(), file=sys.stderr)
        sys.exit(2)
    main(*sys.argv[1:])
