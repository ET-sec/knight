#!/bin/sh
# knight-net probe no-turn, run as root in the guest by sandbox/vm/knight-net.sh probe: knight
# doctor's net relay row asks it while no call's relay is open. It
# passes only when sandbox/vm/net-turn.sh's chain, KNIGHT_TURN, is not on the nat table and
# OUTPUT does not jump to it: no turn was left behind. An iptables that cannot answer
# fails it. Exit 0 says no turn stands; the wrapper prints only pass or fail.
set -u
command -v iptables >/dev/null 2>&1 || exit 1
iptables -t nat -S OUTPUT >/dev/null 2>&1 || exit 1
if iptables -t nat -S KNIGHT_TURN >/dev/null 2>&1; then exit 1; fi
if iptables -t nat -S OUTPUT | grep -q -- '-j KNIGHT_TURN$'; then exit 1; fi
exit 0
