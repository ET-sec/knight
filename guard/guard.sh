#!/bin/sh
# guard.sh ADDRESS [PORT] [--until EPOCH]: allow loopback and traffic to and
# from ADDRESS, or only TCP to and from PORT on ADDRESS when PORT is given;
# drop the rest.
# guard.sh resolve 127.0.0.11 [--until EPOCH]: a name lookup's guard on the
# internal lab network; allow loopback, where Docker's resolver listens, and
# nothing else.
# Then write the ready file, print `ready`, and wait. Without --until the wait
# has no end. With it the guard reads the clock every five seconds, and once
# EPOCH (seconds since 1970, UTC) has come it drops all traffic as `drop`
# does and exits 0, so a tool still running in its namespace keeps no path
# out even when nothing removes the guard. The clock is read each time, so
# the deadline holds across a sleep of the host; a date that fails ends the
# wait early, never late. `guard.sh` is run once per call; `drop` is exec'd
# on halt.
# guard.sh ready: exec'd by the harness while the guard starts; exits 0 once
# the ready file exists, so every rule is in place, and 1 before. Knight reads
# only that exit code, never the guard's output or its container log. The
# file sits on the guard's own /run tmpfs, which the tool, sharing
# only the guard's network namespace, cannot reach. Knight never sets
# KNIGHT_GUARD_READY; only the repository's tests point it elsewhere.
set -eu
READY="${KNIGHT_GUARD_READY:-/run/knight-ready}"
if [ "${1:-}" = "ready" ]; then
  # Written out so that the exit status is the test's alone, whatever set -e does.
  if [ -f "$READY" ]; then exit 0; fi
  exit 1
fi
drop_all() {
  for t in iptables ip6tables; do
    $t -P OUTPUT DROP; $t -P INPUT DROP; $t -F
  done
}
if [ "${1:-}" = "drop" ]; then
  drop_all
  exit 0
fi
mode=address
if [ "${1:-}" = "resolve" ]; then
  mode=resolve
  shift
fi
addr="${1:-}"
if [ "$#" -gt 0 ]; then shift; fi
port=""
if [ "$#" -gt 0 ] && [ "$1" != "--until" ]; then
  port="$1"
  shift
fi
until=""
if [ "$#" -gt 0 ]; then
  # Only --until and one whole number may follow, checked before any rule, so
  # a deadline the guard misread never lets it come up.
  case "$#:$1:${2:-}" in
    2:--until:*[!0-9]* | 2:--until:) until="bad" ;;
    2:--until:*) until="$2" ;;
    *) until="bad" ;;
  esac
  if [ "$until" = bad ]; then
    echo "after the address and port a guard takes only --until and a whole number of seconds since 1970" >&2; exit 2
  fi
fi
if [ "$mode" = resolve ]; then
  # Checked before any rule, so a guard asked to open more than Docker's
  # resolver exits before it is ready and its lookup never starts.
  if [ -n "$port" ]; then echo "a resolve guard takes no port" >&2; exit 2; fi
  if [ "$addr" != 127.0.0.11 ]; then echo "a resolve guard opens only Docker's resolver 127.0.0.11, not $addr" >&2; exit 2; fi
elif [ -z "$addr" ]; then
  echo "a guard needs the one address it opens" >&2; exit 2
fi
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
# Docker answers DNS on 127.0.0.11 inside this namespace and, on a network
# with outside access, forwards it out from its own namespace, which would
# give every tool a path past the firewall. The harness looks the target up
# before the tool starts, so a tool's guard drops that resolver and the tool
# needs no DNS at all. A resolve guard is the one that keeps it: it runs only
# on the internal lab network, where Docker answers lab names itself and
# forwards nothing from the host, and any forward Docker sends from inside
# this namespace meets the DROP policy, since only loopback is accepted.
if [ "$mode" != resolve ]; then
  iptables -A OUTPUT -d 127.0.0.11 -j DROP
fi
for t in iptables ip6tables; do
  $t -A OUTPUT -o lo -j ACCEPT
  $t -A INPUT -i lo -j ACCEPT
done
if [ "$mode" = address ]; then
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
fi
# After the last rule in every mode, so the probe says ready only once the firewall is whole.
: > "$READY"
echo ready
if [ -z "$until" ]; then
  exec sleep 2147483647
fi
while [ "$(date +%s)" -lt "$until" ]; do sleep 5; done
drop_all
exit 0
