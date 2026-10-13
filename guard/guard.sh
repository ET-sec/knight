#!/bin/sh
# guard.sh ADDRESS: allow loopback and traffic to and from ADDRESS, drop the rest.
# Then wait. `guard.sh` is run once per call; `drop` is exec'd on halt.
set -eu
if [ "${1:-}" = "drop" ]; then
  for t in iptables ip6tables; do
    $t -P OUTPUT DROP; $t -P INPUT DROP; $t -F
  done
  exit 0
fi
addr="$1"
for t in iptables ip6tables; do
  $t -P OUTPUT DROP
  $t -P INPUT DROP
  $t -P FORWARD DROP
  $t -F
  $t -A OUTPUT -o lo -j ACCEPT
  $t -A INPUT -i lo -j ACCEPT
done
case "$addr" in
  *:*) t=ip6tables ;;
  *) t=iptables ;;
esac
$t -A OUTPUT -d "$addr" -j ACCEPT
$t -A INPUT -s "$addr" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
echo ready
exec sleep 2147483647
