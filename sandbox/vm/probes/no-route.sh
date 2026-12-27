#!/bin/sh
# knight-net probe no-route, run as root in the guest by sandbox/vm/knight-net.sh probe: no TCP
# connection leaves the guest, to the Mac through Lima's gateway (192.168.5.2) or its host
# name, or to the internet by address or by name. Lima's user-mode network completes a
# guest's handshake only after the host agent's own dial succeeds, so a refused dial reads
# as closed here. The live test listens on the Mac's loopback at CANARY first, so a closed
# canary is the run profile's refusal. Exit 0 is pass; the wrapper prints only pass or fail.
set -u
CANARY=47801
command -v nc >/dev/null 2>&1 || exit 1
for target in "192.168.5.2 $CANARY" "host.lima.internal $CANARY" "192.168.5.2 22" "192.168.5.2 11434" \
    "192.168.5.2 17890" "1.1.1.1 443" "9.9.9.9 443" "github.com 443"; do
  # Split on purpose into an address and a port.
  # shellcheck disable=SC2086
  if nc -z -w 5 $target </dev/null >/dev/null 2>&1; then exit 1; fi
done
exit 0
