#!/bin/sh
# knight-net's turn: one off-lab call's rewrite in the guest, run as root by sandbox/vm/knight-net.sh turn and unturn.
#
#   sh net-turn.sh turn <address> <port>   send TCP to one IPv4 address and port to the net relay
#   sh net-turn.sh unturn                  remove the turn; nothing left behind, whether or not one was there
#
#  The call's tool connects to its approved address and port as it
# would on the lab. Its connection leaves the guest's root network namespace through the rootless daemon's network
# process (rootlesskit with gvisor-tap-vsock, measured on the Mac on 2026-12-21), and the one named chain below, on the
# nat table's OUTPUT, rewrites it to Lima's host alias at the net relay's port. The host agent dials that on the guest's
# behalf, to the Mac's loopback port knight-net's run profile allows, and the relay carries it to the approved address
# alone. The call's own egress guard judges the address before this rewrite, in the container's namespace.
#
# This is the inner layer, never the boundary: VM root can remove it. A connection to the approved address with no
# turn is a real outbound dial by the host agent, which the run profile denies, so the call fails closed; a dial of the
# relay's port reaches only the approved address. The chain holds one rule, for one address and one port, and is read
# back whole after it goes in; anything else there is a failure, and the turn is removed before the script exits.
# sandbox/guard/ is not touched.
set -eu

CHAIN=KNIGHT_TURN
ALIAS=192.168.5.2
RELAY_PORT=60023

die() { echo "net-turn: $*" >&2; exit 1; }

# One IPv4 literal in its one spelling: four decimal octets from 0 to 255, no leading zero, nothing else.
ipv4() {
  case "$1" in ''|*[!0-9.]*|.*|*.|*..*) return 1 ;; esac
  old=$IFS; IFS=.
  # shellcheck disable=SC2086 # split on dots alone; the case above let through digits and dots only
  set -- $1
  IFS=$old
  [ $# -eq 4 ] || return 1
  for octet do
    case "$octet" in 0) ;; 0*) return 1 ;; esac
    [ "${#octet}" -le 3 ] && [ "$octet" -le 255 ] || return 1
  done
}

# One TCP port: a whole number from 1 to 65535 with no leading zero.
tcp_port() {
  case "$1" in ''|*[!0-9]*|0*) return 1 ;; esac
  [ "${#1}" -le 5 ] && [ "$1" -le 65535 ]
}

unturn() {
  while iptables -t nat -C OUTPUT -j "$CHAIN" 2>/dev/null; do iptables -t nat -D OUTPUT -j "$CHAIN"; done
  if iptables -t nat -S "$CHAIN" >/dev/null 2>&1; then
    iptables -t nat -F "$CHAIN"
    iptables -t nat -X "$CHAIN"
  fi
  # Read back: no chain, and no jump to it.
  ! iptables -t nat -S "$CHAIN" >/dev/null 2>&1 || die "the chain $CHAIN is still there after unturn"
  ! iptables -t nat -S OUTPUT | grep -q -- "-j $CHAIN\$" || die "OUTPUT still jumps to $CHAIN after unturn"
}

turn() {
  address=$1 to=$2
  ipv4 "$address" || die "the turn takes one IPv4 address literal, and $address is not one"
  tcp_port "$to" || die "the turn takes one TCP port from 1 to 65535, and $to is not one"
  # A turn left by an earlier call is removed first, so the chain never holds two.
  unturn
  iptables -t nat -N "$CHAIN"
  iptables -t nat -A "$CHAIN" -p tcp -d "$address" --dport "$to" -j DNAT --to-destination "$ALIAS:$RELAY_PORT"
  iptables -t nat -I OUTPUT 1 -j "$CHAIN"
  # Read back whole: the chain and its one rule, and one jump to it from OUTPUT.
  want=$(printf '%s\n' "-N $CHAIN" "-A $CHAIN -d $address/32 -p tcp -m tcp --dport $to -j DNAT --to-destination $ALIAS:$RELAY_PORT")
  got=$(iptables -t nat -S "$CHAIN") || { unturn; die "cannot read the chain $CHAIN back"; }
  [ "$got" = "$want" ] || { unturn; die "the chain $CHAIN does not read back as the one rule it was given"; }
  jumps=$(iptables -t nat -S OUTPUT | grep -c -- "-j $CHAIN\$") || true
  [ "$jumps" = 1 ] || { unturn; die "OUTPUT jumps to $CHAIN $jumps times, not once"; }
}

command -v iptables >/dev/null 2>&1 || die "iptables is not on PATH"
case "${1:-}" in
  turn) [ $# -eq 3 ] || die "turn takes an address and a port"; turn "$2" "$3" ;;
  unturn) [ $# -eq 1 ] || die "unturn takes nothing"; unturn ;;
  *) die "usage: net-turn.sh turn <address> <port> | unturn" ;;
esac
