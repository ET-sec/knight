#!/bin/sh
# guard.sh ADDRESS [PORT [--owner UID]] [--until EPOCH]: allow loopback and
# traffic to and from ADDRESS, or only TCP to and from PORT on ADDRESS when
# PORT is given; drop the rest. With --owner, only the sockets of user UID may
# open a connection to ADDRESS: a brokered call's guard, where the tool and the
# broker share this namespace and the broker alone dials out.
# ADDRESS is exactly one address literal in the canonical text guard.start
# hands down; a prefix, a list, a range, a name, a zone id, a multicast
# address, an IPv6 address that carries another host's IPv4 address, a 6to4
# relay anycast address, 0.0.0.0, :: and 255.255.255.255 are refused before
# any rule. A call that ever needs a second address (an out-of-band
# listener, a recording proxy) gets its own named argument, checked by the
# same rule, never a list in ADDRESS.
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
# Every guard first drops packets carrying an IPv6 routing
# header or IPv4 options (where loose and strict source routing live), so no
# packet it lets out can be steered through another address. A guard for an
# IPv6 address checks with `ip -6 route get` that the address has a route
# from a source outside fe80::/10 and exits 3 otherwise, then admits Neighbor
# Discovery only at hop limit 255, which no packet from beyond the link can
# carry. The address answers in ESTABLISHED alone, and RELATED is accepted
# from it only for the ICMP errors an answer may bring. The path MTU error
# (IPv4 fragmentation needed, IPv6 packet too big) comes from a router on the
# path, so it is accepted as RELATED from any address: conntrack calls an
# error RELATED only when the header it carries matches a flow the guard
# tracks. Router solicitation,
# router advertisement and redirects meet the DROP policy. A kernel without
# the rt, u32 or hl match fails a rule under set -eu, before the ready file.
# One without the connmark or conntrack match, or a brokered guard's kernel
# without the owner match, fails a counting rule first, so the guard prints
# `guard_uncounted: <family> refused` and exits 4, before the ready file.
# guard.sh ready: exec'd by the harness while the guard starts; exits 0 once
# the ready file exists, so every rule is in place, and 1 before. Knight reads
# only that exit code, never the guard's output or its container log. The
# file sits on the guard's own /run tmpfs, which the tool, sharing
# only the guard's network namespace, cannot reach. Knight never sets
# KNIGHT_GUARD_READY; only the repository's tests point it elsewhere.
# Every address guard counts the connections it lets out. Right before the
# OUTPUT accept to its address, with that accept's own match, it sets a
# connmark-once pair: a rule with no target matching -m connmark --mark
# 0x0/0x1, whose packet counter counts each new conntrack entry, then the same
# match with -j CONNMARK --set-xmark 0x1/0x1, so every later packet of that
# entry, a first packet sent again included, passes the first rule uncounted.
# A TCP connection opened again on the 5-tuple of one whose entry is still
# alive, as after a reset from the target, gets no entry of its own: its SYN
# passes as ESTABLISHED with the mark already set. So a reopen rule after the
# pair, with the same match and no target, counts a TCP SYN that conntrack
# calls ESTABLISHED, a state an entry reaches only once it has seen a reply;
# a first SYN sent again is still NEW and passes it uncounted. A family's
# connection count is the pair's counter plus the reopen rule's. It can read
# high only for a SYN sent again after its SYN/ACK reached conntrack, never
# low. The pair uses bit 0x1 of the connection mark, and no other rule in the
# guard's namespace reads or sets a mark. All three rules fall through, so no
# verdict changes, and a packet the accept would not let out is never counted.
# No other rule counts the TCP SYN flag, and none counts conntrack's NEW
# state: both read 2 for one connection whose first packet was sent again. A
# guard opened to an address with no port counts each entry to it, of any
# protocol, and each TCP connection opened again; a UDP or other flow that
# reuses a 5-tuple while its entry is alive is that same entry, counted once.
# A resolve guard opens no address and sets none of these rules.
# Before the ready file the guard checks its three counting rules with -C. A
# rule refused when set, or missing at the check, prints the line
# `guard_uncounted: <family> refused` or `guard_uncounted: <family> missing`
# (family ipv4 or ipv6) to stderr and exits 4, so the guard never reports
# ready and no call runs uncounted.
# guard.sh counts: read only; it lists each family's OUTPUT chain with exact
# counters and sets, checks and zeroes nothing. It prints one line,
# `counts v4=<n> v6=<n> dropped4=<n> dropped6=<n>`: each family's connection
# count, the packet counters of its pair's first rule and of its reopen rule
# added, 0 for the family the guard opens no address in, and the packets each
# family's OUTPUT DROP policy took. Each is a whole number. A resolve guard
# holds no pair by design, so when each family's OUTPUT chain holds only drops
# to every address and one loopback accept, its rule set, both counts read 0.
# When it cannot read one, or any other guard holds no pair, or the guard
# holds a pair in each family, more than one in a family, or a pair without
# exactly one reopen rule beside it, it prints nothing on stdout, one line
# starting `guard_counts_unread:` on stderr, and exits 1.
set -eu
READY="${KNIGHT_GUARD_READY:-/run/knight-ready}"
if [ "${1:-}" = "ready" ]; then
  # Written out so that the exit status is the test's alone, whatever set -e does.
  if [ -f "$READY" ]; then exit 0; fi
  exit 1
fi
unread() {
  echo "guard_counts_unread: $*" >&2; exit 1
}
whole() {
  case "$1" in "" | *[!0-9]*) return 1 ;; esac
}
# A counter the shell can add to another without overflow: a whole number of at most 18 digits.
counter() {
  whole "$1" && case "$1" in ???????????????????*) return 1 ;; esac
}
if [ "${1:-}" = "counts" ]; then
  set -f
  ifs="$IFS" rules=0 bare=0
  for family in ipv4 ipv6; do
    if [ "$family" = ipv4 ]; then t=iptables; else t=ip6tables; fi
    listing=$($t -L OUTPUT -n -v -x) || unread "$family listing failed"
    policy="" conns=0 seen=0 again=0 reopened=0 loops=0 others=0
    IFS='
'
    for line in $listing; do
      IFS=' '
      # Unquoted, under set -f, so the words split on spaces and a * column stays a word.
      set -- $line
      case "$*" in
        "Chain OUTPUT "*)
          # Chain OUTPUT (policy DROP <packets> packets, <bytes> bytes), once.
          if [ -n "$policy" ] || [ "$#" != 8 ] || [ "$2:$3:$4:$6:$8" != "OUTPUT:(policy:DROP:packets,:bytes)" ] || ! whole "$5"; then
            unread "$family policy unread"
          fi
          policy="$5"
          ;;
        *" connmark match 0x0/0x1")
          seen=$((seen + 1))
          if [ "$seen" -gt 1 ]; then unread "$family counted twice"; fi
          if ! counter "$1"; then unread "$family counter unread"; fi
          conns="$1"
          ;;
        # The reopen rule: --syn lists as flags:0x17/0x02, its state last.
        *" flags:0x17/0x02 "*"ctstate ESTABLISHED")
          again=$((again + 1))
          if [ "$again" -gt 1 ]; then unread "$family reopen counted twice"; fi
          if ! counter "$1"; then unread "$family reopen counter unread"; fi
          reopened="$1"
          ;;
        "pkts bytes target "*) ;;
        *)
          # Every other rule: a resolve guard holds only drops to every address and one loopback accept.
          case "${3:-}: $* " in
            DROP:*" 127.0.0.11 "*) others=$((others + 1)) ;;
            DROP:*) ;;
            ACCEPT:*" lo "*) loops=$((loops + 1)) ;;
            *) others=$((others + 1)) ;;
          esac
          ;;
      esac
    done
    IFS="$ifs"
    if [ -z "$policy" ]; then unread "$family policy unread"; fi
    if [ "$seen" != "$again" ]; then unread "$family counting rules unpaired"; fi
    conns=$((conns + reopened))
    rules=$((rules + seen))
    if [ "$seen:$loops:$others" = 0:1:0 ]; then bare=$((bare + 1)); fi
    if [ "$family" = ipv4 ]; then v4="$conns" dropped4="$policy"; else v6="$conns" dropped6="$policy"; fi
  done
  if [ "$rules" = 0 ] && [ "$bare" = 2 ]; then
    # A resolve guard's rule set in both families: it opens no address, so it let no connection out.
    echo "counts v4=0 v6=0 dropped4=$dropped4 dropped6=$dropped6"
    exit 0
  fi
  if [ "$rules" = 0 ]; then unread "no counting rule"; fi
  if [ "$rules" != 1 ]; then unread "counting rules in both families"; fi
  echo "counts v4=$v4 v6=$v6 dropped4=$dropped4 dropped6=$dropped6"
  exit 0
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
if [ "$#" -gt 0 ] && [ "$1" != "--until" ] && [ "$1" != "--owner" ]; then
  port="$1"
  shift
fi
owner=""
if [ "$#" -gt 0 ] && [ "$1" = "--owner" ]; then
  # The one user whose sockets may reach the address, checked before any rule.
  # iptables reads a number with a leading zero as octal, so only a plain
  # whole number up to the largest user id it takes is accepted. User 0 is
  # root, which a tool in the namespace may run as, so it is never the owner.
  case "${2:-}" in
    "" | 0 | *[!0-9]* | 0?* | ???????????*) owner="bad" ;;
    *) owner="$2" ;;
  esac
  if [ "$owner" != bad ] && [ "$owner" -gt 4294967294 ]; then owner="bad"; fi
  if [ "$owner" = bad ]; then
    echo "--owner takes one whole number from 1 to 4294967294 written without a leading zero: the user the guard lets out to its address" >&2; exit 2
  fi
  shift 2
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
  if [ -n "$owner" ]; then echo "a resolve guard takes no owner" >&2; exit 2; fi
  if [ "$addr" != 127.0.0.11 ]; then echo "a resolve guard opens only Docker's resolver 127.0.0.11, not $addr" >&2; exit 2; fi
elif [ -z "$addr" ]; then
  echo "a guard needs the one address it opens" >&2; exit 2
fi
if [ -n "$owner" ] && [ -z "$port" ]; then
  echo "a guard lets one user alone out only to one port; --owner needs the port" >&2; exit 2
fi
# The port is plain decimal digits as guard.start writes them (str of an int): iptables reads a leading zero as
# octal, so 010 would open port 8, and a long digit run would overflow the shell's test before the range is judged.
case "$port" in
  "") ;;
  *[!0-9]*) echo "port must be a number" >&2; exit 2 ;;
  0) echo "port out of range" >&2; exit 2 ;;
  0?*) echo "a port is written without a leading zero, since iptables reads a leading zero as octal" >&2; exit 2 ;;
  ??????*) echo "port out of range" >&2; exit 2 ;;
  *) if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then echo "port out of range" >&2; exit 2; fi ;;
esac
# The address is exactly one address literal, parsed here and never left to
# iptables, which would open a prefix, a list, or a name it resolves itself
# (fail-open audit S8). guard.start hands down only ipaddress's canonical
# text, so only that is taken: a dotted quad of four decimal parts from 0 to
# 255 with no leading zero, or lowercase IPv6 as Python prints it. The value
# stays inside quotes, matched by case alone, until its characters are
# proven, and file name expansion is off for the parse. A leading - is no
# address character, so it never reaches iptables as an option. Every
# refusal exits 2 before any rule and before the ready file.
set -f
refuse() { printf '%s\n' "$1" >&2; exit 2; }
literal="a guard opens one address literal, a dotted quad of four decimal parts from 0 to 255 with no leading zero or lowercase IPv6 as Python prints it, and its address is neither"
family=""
# An IPv4 address written inside an IPv6 one is refused before any rule, so
# ip6tables never opens a spelling the gate judged as the other family's.
case "$addr" in
  *%*) refuse "a guard opens no zone id: a zone names an interface of the host, which means nothing in the guard's own namespace" ;;
  *:*.*) refuse "a guard opens an IPv6 address only in hexadecimal groups, not the IPv4 spelling inside $addr" ;;
  *[!0-9.]*) ;;
  *) family=4 ;;
esac
case "$addr" in
  *[!0-9a-f:]*) ;;
  *:*) family=6 ;;
esac
if [ -z "$family" ]; then refuse "$literal"; fi
# Each IPv4 part is checked as text, one to three digits with no leading
# zero, before it is read as a number: shell arithmetic reads 010 as octal.
if [ "$family" = 4 ]; then
  rest="$addr."
  n=0
  while [ -n "$rest" ]; do
    part="${rest%%.*}"
    rest="${rest#*.}"
    n=$((n + 1))
    case "$part" in
      [0-9] | [1-9][0-9] | [1-9][0-9][0-9]) ;;
      *) refuse "$literal" ;;
    esac
    if [ "$n" -gt 4 ] || [ "$part" -gt 255 ]; then refuse "$literal"; fi
  done
  if [ "$n" -ne 4 ]; then refuse "$literal"; fi
  case "$addr" in
    0.0.0.0) refuse "a guard opens one address, and 0.0.0.0 is the unspecified address, which stands for every address" ;;
    255.255.255.255) refuse "a guard opens one host, and 255.255.255.255 is the limited broadcast address, which reaches every host on the link" ;;
  esac
  part="${addr%%.*}"
  if [ "$part" -ge 224 ] && [ "$part" -le 239 ]; then
    refuse "a guard opens one host, and $addr is a multicast address, which reaches many"
  fi
  # The IPv4 side of 6to4, 192.88.99.0/24, as the gate's never-connect list has
  # it: each part is canonical by now, so the text names the /24 exactly.
  case "$addr" in
    192.88.99.*) refuse "a guard opens no 6to4 relay anycast address (192.88.99.0/24), as $addr is: its traffic goes through a relay to an IPv6 host the rule does not name" ;;
  esac
fi
# Python prints each IPv6 group in one to four lowercase hexadecimal digits
# with no leading zero, and writes :: for the longest run of two or more zero
# groups, the first of two as long; any other spelling is refused. groups
# appends z for each zero group of its argument and n for each other one.
groups() {
  if [ -z "$1" ]; then return 0; fi
  rest="$1:"
  while [ -n "$rest" ]; do
    group="${rest%%:*}"
    rest="${rest#*:}"
    case "$group" in
      0) pattern="${pattern}z" ;;
      [1-9a-f] | [1-9a-f][0-9a-f] | [1-9a-f][0-9a-f][0-9a-f] | [1-9a-f][0-9a-f][0-9a-f][0-9a-f]) pattern="${pattern}n" ;;
      *) refuse "$literal" ;;
    esac
  done
}
if [ "$family" = 6 ]; then
  case "$addr" in
    ::) refuse "a guard opens one address, and :: is the unspecified address, which stands for every address" ;;
    *:::* | *::*::* | :[!:]* | *[!:]: | :) refuse "$literal" ;;
    *::*) gap=yes head="${addr%%::*}" tail="${addr#*::}" ;;
    *) gap=no head="$addr" tail="" ;;
  esac
  pattern=""
  groups "$head"
  before="$pattern"
  pattern=""
  groups "$tail"
  after="$pattern"
  if [ "$gap" = no ]; then
    if [ "${#before}" -ne 8 ]; then refuse "$literal"; fi
    case "$before" in *zz*) refuse "$literal" ;; esac
  else
    run=$((8 - ${#before} - ${#after}))
    if [ "$run" -lt 2 ]; then refuse "$literal"; fi
    zeros=""
    while [ "${#zeros}" -lt "$run" ]; do zeros="${zeros}z"; done
    # The :: takes its whole run, no earlier run is as long, no later one longer.
    case "$before:$after" in *z:* | *:z* | *"$zeros"*:* | *:*"${zeros}z"*) refuse "$literal" ;; esac
  fi
  case "$addr" in
    ::ffff:*:*:*) ;;
    ::ffff:*:*) refuse "a guard opens no IPv4 address carried inside an IPv6 one, as $addr is" ;;
  esac
  # A translator on the path takes an address in these prefixes on to the IPv4
  # host it carries, so each is refused, as the gate's translated rule does:
  # NAT64 64:ff9b::/96 and 64:ff9b:1::/48, 6to4 2002::/16, Teredo 2001::/32 and
  # IPv4-compatible ::/96. The text is canonical by now, so a /96 holds :: and
  # at most two groups after it, Teredo's zero second group is 0 or the start
  # of the ::, and ::1, loopback, is left out of ::/96 as the gate leaves it.
  case "$addr" in
    64:ff9b::*:*:* | ::*:*:* | ::1) ;;
    64:ff9b::* | 64:ff9b:1:* | 2002:* | 2001::* | 2001:0:* | ::*) refuse "a guard opens no IPv6 address that carries another host's IPv4 address (NAT64, 6to4, Teredo or IPv4-compatible), as $addr does" ;;
  esac
  case "$addr" in
    ff[0-9a-f][0-9a-f]:*) refuse "a guard opens one host, and $addr is a multicast address, which reaches many" ;;
  esac
fi
set +f
for t in iptables ip6tables; do
  $t -P OUTPUT DROP
  $t -P INPUT DROP
  $t -P FORWARD DROP
  $t -F
done
# Every guard, resolve guards included: a routing header, or IPv4 options
# (header length above 5 words), could send a packet through an address the
# guard does not open.
ip6tables -A OUTPUT -m rt -j DROP
iptables -A OUTPUT -m u32 --u32 "0>>24&0x0F=6:15" -j DROP
if [ "$mode" = address ]; then
  case "$addr" in
    *:*)
      # The route must leave from an address outside fe80::/10: right after
      # the container joins, its link-local address may still be tentative,
      # while Docker's unique local address carries no wait. Nothing waits.
      if ! route=$(ip -6 route get "$addr"); then
        echo "no IPv6 route to $addr on this network" >&2; exit 3
      fi
      src=""
      prev=""
      set -f
      for word in $route; do
        if [ "$prev" = src ]; then src="$word"; break; fi
        prev="$word"
      done
      set +f
      case "$src" in
        "") echo "no IPv6 route to $addr on this network: it names no source address" >&2; exit 3 ;;
        [fF][eE][89aAbB][0-9a-fA-F]:*) echo "no IPv6 route to $addr on this network: its source $src is link-local" >&2; exit 3 ;;
      esac
      ;;
  esac
fi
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
# count -A|-C MATCH...: set, or check, the connmark-once pair and the reopen
# rule for MATCH in family $t, the words of the accept they stand before; or
# say which family would run uncounted and exit 4, before the ready file. The
# reopen rule is TCP's alone, so a MATCH with no protocol gains -p tcp.
count() {
  action="$1"; shift
  if [ "$action" = -A ]; then why=refused; else why=missing; fi
  case " $* " in *" -p tcp "*) tcp="" ;; *) tcp="-p tcp" ;; esac
  # $tcp unquoted: no word when empty, two when set.
  if ! $t "$action" OUTPUT "$@" -m connmark --mark 0x0/0x1 ||
    ! $t "$action" OUTPUT "$@" -m connmark --mark 0x0/0x1 -j CONNMARK --set-xmark 0x1/0x1 ||
    ! $t "$action" OUTPUT "$@" $tcp --syn -m conntrack --ctstate ESTABLISHED; then
    echo "guard_uncounted: $family $why" >&2; exit 4
  fi
}
if [ "$mode" = address ]; then
  case "$addr" in
    *:*)
      t=ip6tables proto=ipv6-icmp flag=--icmpv6-type mtu=packet-too-big family=ipv6
      errors="destination-unreachable time-exceeded parameter-problem"
      # Neighbour solicitation and advertisement go to and come from the
      # neighbour and its solicited-node multicast address, so they name no
      # address; hop limit 255 keeps them to this link.
      for kind in neighbour-solicitation neighbour-advertisement; do
        for chain in OUTPUT INPUT; do
          ip6tables -A "$chain" -p ipv6-icmp --icmpv6-type "$kind" -m hl --hl-eq 255 -j ACCEPT
        done
      done
      ;;
    *)
      t=iptables proto=icmp flag=--icmp-type mtu=fragmentation-needed family=ipv4
      errors="destination-unreachable time-exceeded parameter-problem"
      ;;
  esac
  if [ -n "$owner" ]; then
    # A brokered call: the tool and the broker share this namespace, so the
    # address is opened to the broker's user alone. The owner match reads
    # only on OUTPUT, where the socket that sends a packet is known; the
    # answers come back on the ESTABLISHED rule, to the broker's
    # connections only, since no other socket here could open one.
    # The positional words hold each accept's match from here on, for its
    # counting rules now and for the check before the ready file.
    set -- -d "$addr" -p tcp --dport "$port" -m owner --uid-owner "$owner"
    count -A "$@"
    $t -A OUTPUT -d "$addr" -p tcp --dport "$port" -m owner --uid-owner "$owner" -j ACCEPT
    $t -A INPUT -s "$addr" -p tcp --sport "$port" -m conntrack --ctstate ESTABLISHED -j ACCEPT
  elif [ -n "$port" ]; then
    set -- -d "$addr" -p tcp --dport "$port"
    count -A "$@"
    $t -A OUTPUT -d "$addr" -p tcp --dport "$port" -j ACCEPT
    $t -A INPUT -s "$addr" -p tcp --sport "$port" -m conntrack --ctstate ESTABLISHED -j ACCEPT
  else
    set -- -d "$addr"
    count -A "$@"
    $t -A OUTPUT -d "$addr" -j ACCEPT
    $t -A INPUT -s "$addr" -m conntrack --ctstate ESTABLISHED -j ACCEPT
  fi
  for kind in $errors; do
    $t -A INPUT -s "$addr" -p "$proto" "$flag" "$kind" -m conntrack --ctstate RELATED -j ACCEPT
  done
  # Path MTU discovery: the error comes from whichever router on the path
  # cannot pass the packet, so it names no source, and RELATED keeps it to an
  # error about a flow the guard tracks. Every other error stays on -s.
  $t -A INPUT -p "$proto" "$flag" "$mtu" -m conntrack --ctstate RELATED -j ACCEPT
fi
if [ "$mode" = address ]; then
  # Every counting rule is in place, or the guard never says ready.
  count -C "$@"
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
