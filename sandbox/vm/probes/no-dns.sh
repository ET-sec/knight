#!/bin/sh
# knight-net probe no-dns, run as root in the guest by sandbox/vm/knight-net.sh probe: no name
# resolves, through the servers sandbox/vm/knight-net.yaml names or anything else the guest's
# resolver tries. Exit 0 is pass; the wrapper prints only pass or fail.
set -u
command -v getent >/dev/null 2>&1 || exit 1
for name in github.com example.com; do
  if getent hosts "$name" >/dev/null 2>&1; then exit 1; fi
done
exit 0
