#!/bin/sh
# guard.sh ADDRESS [PORT]: allow loopback and traffic to and from ADDRESS, or
# only TCP to and from PORT on ADDRESS when PORT is given; drop the rest.
# Then wait. `guard.sh` is run once per call; `drop` is exec'd on halt.
set -eu
if [ "${1:-}" = "drop" ]; then
  for t in iptables ip6tables; do
    $t -P OUTPUT DROP; $t -P INPUT DROP; $t -F
  done
  exit 0
fi
addr="$1"
port="${2:-}"
case "$port" in
  "") ;;
  *[!0-9]*) echo "port must be a number" >&2; exit 2 ;;
  *) if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then echo "port out of range" >&2; exit 2; fi ;;
esac
for t in iptables ip6tables; do
  $t -P OUTPUT DROP
  $t -P INPUT DROP
  $t -P FORWARD DROP
  $t -F
done
# Docker answers DNS on 127.0.0.11 inside this namespace and forwards it out,
# which would give every tool a path past the firewall. The harness resolves
# names before the tool starts, so the tool needs no DNS at all.
iptables -A OUTPUT -d 127.0.0.11 -j DROP
for t in iptables ip6tables; do
  $t -A OUTPUT -o lo -j ACCEPT
  $t -A INPUT -i lo -j ACCEPT
done
case "$addr" in
  *:*) t=ip6tables ;;
  *) t=iptables ;;
esac
if [ -n "$port" ]; then
  $t -A OUTPUT -d "$addr" -p tcp --dport "$port" -j ACCEPT
  $t -A INPUT -s "$addr" -p tcp --sport "$port" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
else
  $t -A OUTPUT -d "$addr" -j ACCEPT
  $t -A INPUT -s "$addr" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
fi
echo ready
exec sleep 2147483647
