#!/bin/bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# Sourced by l2tp-baseline.sh (UNDERLAY=4) and l2tp6-baseline.sh
# (UNDERLAY=6), INSIDE the builder container: the bng_l2tp
# Clocks/Packet rows of osvbng ADR 0079 point 16 and the byte checks of
# what its nodes write and accept. One VPP, four pg interfaces:
#
#   pg0  the access side: three PPPoE sessions, one terminated (the
#        bng_pppoe rows every bng_l2tp row is compared with, measured
#        in the same run) and two handed off to a tunnel
#   pg1  the tunnels' underlay, UDP checksums made in software
#   pg2  the routed side of the terminated L2TP sessions' subscribers
#   pg3  a second underlay whose port computes UDP checksums
#
# and three tunnels, each with one terminated session:
#
#   OFF  on pg1, the data checksum disabled (IPv4 only: over IPv6 the
#        flag has no say and this tunnel is ON's twin)
#   ON   on pg1, the data checksum computed in the node
#   HW   on pg3, the data checksum handed to the port
#
# Release build only; a debug number is worse than none. The rig
# measures and shows; it asserts nothing. A byte check prints the
# fields a reader compares with rfc2661 3.1 and the outer headers; the
# osvbng lab's Robot suites are the proofs against real peers.

set -euo pipefail

B=/work/vpp/build-root/${VPP_BUILD_DIR:-build-vpp-native}/vpp
export LD_LIBRARY_PATH=$B/lib/x86_64-linux-gnu
mkdir -p /run/vpp

MEASURE_SECONDS=${MEASURE_SECONDS:-5}
WORKERS=${WORKERS:-0}
CPU="cpu { main-core 0 }"
[ "$WORKERS" -gt 0 ] && CPU="cpu { main-core 0 workers $WORKERS }"

cli() { "$B/bin/vppctl" -s /run/vpp/cli.sock "$@"; }

# ------------------------------------------------------------------
# Frames, as hex strings.

h16() { printf '%04x' "$1"; }
zeros() { [ "$1" -gt 0 ] && printf '00%.0s' $(seq 1 "$1") || true; }

# The Internet checksum (rfc1071) of a hex string, as four hex digits.
csum16() {
  local h=$1 s=0 i
  ((${#h} % 4)) && h=${h}00
  for ((i = 0; i < ${#h}; i += 4)); do s=$((s + 0x${h:i:4})); done
  while ((s >> 16)); do s=$(((s & 0xffff) + (s >> 16))); done
  printf '%04x' $((~s & 0xffff))
}

# IPv4: src dst proto payload [tos], DF set, TTL 64.
ip4() {
  local len=$((20 + ${#4} / 2)) tos=${5:-00} a b
  a="45${tos}$(h16 $len)0000400040$3"
  b="$1$2"
  echo "${a}$(csum16 "${a}0000${b}")${b}$4"
}

# IPv6: src dst next-header payload [first word] [hop limit], hop
# limit 64 unless given (two hex digits).
ip6() {
  echo "${5:-60000000}$(h16 $((${#4} / 2)))${3}${6:-40}$1$2$4"
}

# ICMPv6 with its checksum over the pseudo-header (rfc4443 2.3, rfc8200
# 8.1): src dst type code rest [bad], type and code two hex digits each.
# A sixth argument flips a bit of the checksum.
icmp6() {
  local c
  c=$(csum16 "$1$2$(printf '%08x' $((4 + ${#5} / 2)))0000003a$3$4""0000$5")
  [ -n "${6:-}" ] && c=$(h16 $((0x$c ^ 1)))
  echo "$3$4$c$5"
}

# UDP with no checksum, and with one over the pseudo-header of either
# family: src dst sport dport payload.
udp0() { echo "$(h16 "$1")$(h16 "$2")$(h16 $((8 + ${#3} / 2)))0000$3"; }
udp4() {
  local len=$((8 + ${#5} / 2)) u c
  u="$(h16 "$3")$(h16 "$4")$(h16 $len)"
  c=$(csum16 "$1$2""0011$(h16 $len)${u}0000$5")
  [ "$c" = 0000 ] && c=ffff
  echo "${u}${c}$5"
}
udp6() {
  local len=$((8 + ${#5} / 2)) u c
  u="$(h16 "$3")$(h16 "$4")$(h16 $len)"
  c=$(csum16 "$1$2""0000$(h16 $len)00000011${u}0000$5")
  [ "$c" = 0000 ] && c=ffff
  echo "${u}${c}$5"
}

eth() { echo "$1$2$3$4"; } # dst src type payload

# An L2TP data message from the peer for the tunnel and session ids
# given (ours: rfc2661 3.1, the ids are the recipient's), behind the
# outer headers of the underlay: flags tid sid body [sport] [zero].
# The UDP checksum is zero over IPv4, as bngblaster and xl2tpd send it,
# and computed over IPv6 unless a sixth argument asks for the zero a
# receiver must drop.
from_peer() {
  local msg="$1$(h16 "$2")$(h16 "$3")$4" sport=${5:-1701}
  if [ "$UNDERLAY" = 4 ]; then
    eth "$MAC1HEX" 020000000003 0800 "$(ip4 "$PEER" "$LOCAL" 11 "$(udp0 "$sport" 1701 "$msg")")"
  elif [ -n "${6:-}" ]; then
    eth "$MAC1HEX" 020000000003 86dd "$(ip6 "$PEER" "$LOCAL" 11 "$(udp0 "$sport" 1701 "$msg")")"
  else
    eth "$MAC1HEX" 020000000003 86dd "$(ip6 "$PEER" "$LOCAL" 11 "$(udp6 "$PEER" "$LOCAL" "$sport" 1701 "$msg")")"
  fi
}

# The frame a row is measured with is 300 octets on the wire whatever
# is inside: the filler makes up the difference.
OUTER=$([ "$UNDERLAY" = 4 ] && echo 28 || echo 48)
inner4() { # src dst total-ip-octets
  ip4 "$1" "$2" 11 "$(udp0 1000 2000 "$(zeros $(($3 - 28)))")"
}
inner6() {
  ip6 "$1" "$2" 11 "$(udp0 1000 2000 "$(zeros $(($3 - 48)))")"
}

# ------------------------------------------------------------------
# Streams, samples and captures.

raw_stream() { # name source hex [rate] [worker] [limit]
  local rate="" worker=""
  [ -n "${4:-}" ] && rate="rate $4"
  [ -n "${5:-}" ] && worker="worker $5"
  cli packet-generator new "name $1 limit ${6:-0} $rate $worker node ethernet-input source $2 size $((${#3} / 2))-$((${#3} / 2)) data { hex 0x$3 }"
}

ERRORS="bng-l2tp|bng-pppoe|bng-punt|bng-qos|ip4-frag|ip6-frag"

sample() { # nodes...
  cli clear runtime
  cli clear errors
  sleep "$MEASURE_SECONDS"
  printf '%-24s %14s %14s %12s\n' node clocks/pkt vectors/call pkts
  for node in "$@"; do
    cli show runtime | awk -v n="$node" \
      '/^Thread [0-9]+/ {t=$2} $1==n {printf "%-24s %14s %14s %12s  thread %s\n", $1, $6, $7, $4, t}'
  done
  cli show errors | grep -E "$ERRORS" | sed 's/^/    /' || true
}

measure() { # label stream-fn nodes...
  local label=$1 fn=$2; shift 2
  echo "--- $label, paced 50000pps"
  $fn "$label-paced" 50000
  cli packet-generator enable
  sample "$@"
  cli packet-generator disable
  cli packet-generator delete "$label-paced"
  echo "--- $label, saturated"
  $fn "$label-sat" ""
  cli packet-generator enable
  sample "$@"
  cli packet-generator disable
  cli packet-generator delete "$label-sat"
}

# Sends a few frames and prints the node counters that moved.
show_counters() { # label stream-fn
  cli clear errors
  $2 "show" 100 "" 20
  cli packet-generator enable
  sleep 1
  cli packet-generator disable
  cli packet-generator delete show
  echo "--- $1"
  cli show errors | grep -E "$ERRORS" | sed 's/^/    /' || true
}

CAP=/tmp/cap.pcap
# Sends a few frames with the first four leaving an interface captured.
capture() { # out-interface stream-fn
  rm -f "$CAP"
  cli packet-generator capture "$1" pcap "$CAP" count 4 >/dev/null
  $2 "cap" 100 "" 8
  cli packet-generator enable
  sleep 2
  cli packet-generator disable
  cli packet-generator delete cap
  cli packet-generator capture "$1" disable >/dev/null 2>&1 || true
}

# The nth frame of the capture (from 0) as a hex string; empty when
# fewer were captured. A pcap file is a 24 octet header, then per
# frame 16 octets whose third word is the captured length.
frame() {
  local off=24 i len size
  [ -s "$CAP" ] || return 0
  size=$(stat -c %s "$CAP")
  for ((i = 0; i <= $1; i++)); do
    # Asked for one more frame than the file holds: od would complain
    # of an offset past its end.
    ((off + 16 <= size)) || return 0
    len=$(od -An -tu4 -j$((off + 8)) -N4 "$CAP" | tr -d ' ')
    [ -n "$len" ] || return 0
    if ((i == $1)); then
      od -An -tx1 -v -j$((off + 16)) -N"$len" "$CAP" | tr -d ' \n'
      echo
      return 0
    fi
    off=$((off + 16 + len))
  done
}

f() { echo "${1:$(($2 * 2)):$(($3 * 2))}"; } # hex offset octets

# The newest punt of every ring, read from bng_punt's region as a
# driver reads it (bng_punt_shared.h: the header's geometry, a ring's
# head, a 24 octet descriptor, its data slot), with the sender in front
# of an L2TP control message. Nothing consumes the region on this rig,
# so the newest is the one before the head.
SHM=/dev/shm/osvbng-punt
shm() { od -An -t"$1" -j"$2" -N"${1:1}" "$SHM" | tr -d ' '; } # type offset
last_punts() {
  local rings size stride ring0 r ring head d off len x
  [ -r "$SHM" ] || { echo "    no punt region at $SHM"; return 0; }
  rings=$(shm u4 16); size=$(shm u4 20); stride=$(shm u4 24); ring0=$(shm u4 28)
  for ((r = 0; r < rings; r++)); do
    ring=$((ring0 + r * stride))
    head=$(shm u8 "$ring")
    [ "$head" -gt 0 ] || continue
    d=$((ring + 64 + ((head - 1) & (size - 1)) * 24))
    off=$(shm u4 "$d"); len=$(shm u2 $((d + 8)))
    echo "    ring $r: protocol $(shm u1 $((d + 10))) kind $(shm u1 $((d + 11))) handle $(shm u4 $((d + 12))) length $len"
    x=$(od -An -tx1 -v -j"$off" -N32 "$SHM" | tr -d ' \n')
    echo "      sender 0x$(f "$x" 0 16) port $((0x$(f "$x" 16 2))) ip6 $((0x$(f "$x" 18 1))), then L2TP 0x$(f "$x" 20 12)"
  done
}

# Prints the outer headers and the L2TP header of a captured frame,
# field by field, and whether its UDP checksum verifies.
explain() {
  local x=$1 l3=14 l4 udp ulen sum fl flags
  if [ -z "$x" ]; then echo "    (nothing captured)"; return; fi
  if [ "$(f "$x" 12 2)" = 0800 ]; then
    l4=$((l3 + 20))
    echo "    outer IPv4: tos 0x$(f "$x" 15 1) length $((0x$(f "$x" 16 2))) id 0x$(f "$x" 18 2) flags+offset 0x$(f "$x" 20 2) ttl $((0x$(f "$x" 22 1))) protocol $((0x$(f "$x" 23 1)))"
    echo "      header checksum $([ "$(csum16 "$(f "$x" 14 20)")" = 0000 ] && echo verifies || echo WRONG)"
    if [ $((0x$(f "$x" 20 2) & 0x3fff)) -ne 0 ]; then echo "      a fragment: no UDP header to read"; return; fi
    udp=$(f "$x" $l4 8)
    ulen=$((0x$(f "$x" $((l4 + 4)) 2)))
    sum=$(csum16 "$(f "$x" 26 8)0011$(h16 $ulen)$(f "$x" $l4 $ulen)")
  else
    fl=$(f "$x" 14 4)
    echo "    outer IPv6: traffic class 0x$(printf %02x $(((0x$fl >> 20) & 0xff))) flow label 0x$(printf %05x $((0x$fl & 0xfffff))) payload $((0x$(f "$x" 18 2))) next header $((0x$(f "$x" 20 1))) hop limit $((0x$(f "$x" 21 1)))"
    if [ "$(f "$x" 20 1)" = 2c ]; then
      echo "      Fragment header: next header $((0x$(f "$x" 54 1))) offset+M 0x$(f "$x" 56 2) id 0x$(f "$x" 58 4)"
      return
    fi
    l4=$((l3 + 40))
    udp=$(f "$x" $l4 8)
    ulen=$((0x$(f "$x" $((l4 + 4)) 2)))
    sum=$(csum16 "$(f "$x" 22 32)0000$(h16 $ulen)00000011$(f "$x" $l4 $ulen)")
  fi
  echo "    UDP: source port $((0x${udp:0:4})) destination port $((0x${udp:4:4})) length $ulen checksum 0x${udp:12:4} $(
    if [ "${udp:12:4}" = 0000 ]; then echo "(none)"; elif [ "$sum" = 0000 ]; then echo "(verifies)"; else echo "(WRONG)"; fi)"
  flags=$(f "$x" $((l4 + 8)) 2)
  if [ $((0x$flags & 0x8000)) -ne 0 ]; then
    echo "    L2TP control: flags 0x$flags, the message as the sender gave it"
    return
  fi
  echo "    L2TP data: flags 0x$flags (T $(((0x$flags >> 15) & 1)) L $(((0x$flags >> 14) & 1)) S $(((0x$flags >> 11) & 1)) O $(((0x$flags >> 9) & 1)) P $(((0x$flags >> 8) & 1)) Ver $((0x$flags & 15))) tunnel id $((0x$(f "$x" $((l4 + 10)) 2))) session id $((0x$(f "$x" $((l4 + 12)) 2)))"
  if [ $((0x$flags & 0x0800)) -ne 0 ]; then
    echo "      Ns $((0x$(f "$x" $((l4 + 14)) 2))) Nr $((0x$(f "$x" $((l4 + 16)) 2))), then PPP 0x$(f "$x" $((l4 + 18)) 4)"
  else
    echo "      then PPP 0x$(f "$x" $((l4 + 14)) 4)"
  fi
}

# Captures what leaves an interface while a command runs and for the
# seconds after it, up to count frames: for what VPP sends by itself.
capture_cmd() { # out-interface count seconds command...
  local out=$1 count=$2 secs=$3
  shift 3
  rm -f "$CAP"
  cli packet-generator capture "$out" pcap "$CAP" count "$count" >/dev/null
  "$@"
  sleep "$secs"
  cli packet-generator capture "$out" disable >/dev/null 2>&1 || true
}

# Milliseconds between the first and the second frame of the capture,
# from the two record headers (seconds, then microseconds).
frame_gap() {
  local len s0 u0 s1 u1
  [ "$(frames)" -ge 2 ] || { echo "-"; return 0; }
  s0=$(od -An -tu4 -j24 -N4 "$CAP" | tr -d ' '); u0=$(od -An -tu4 -j28 -N4 "$CAP" | tr -d ' ')
  len=$(od -An -tu4 -j32 -N4 "$CAP" | tr -d ' ')
  s1=$(od -An -tu4 -j$((40 + len)) -N4 "$CAP" | tr -d ' '); u1=$(od -An -tu4 -j$((44 + len)) -N4 "$CAP" | tr -d ' ')
  echo $(((s1 - s0) * 1000 + (u1 - u0) / 1000))
}

# How many frames the capture holds.
frames() {
  local n=0
  while [ -n "$(frame $n)" ]; do n=$((n + 1)); done
  echo $n
}

# Prints the IPv6 Router Advertisement inside a captured data message
# without Ns (rfc4861 4.2): the IPv6 header, the RA's fixed part,
# whether its checksum verifies over the pseudo-header (rfc8200 8.1),
# and each option with its type, its length in octets and its octets.
explain_ra() {
  local x=$1 ip len icmp o t l
  [ -n "$x" ] || return 0
  # Ethernet 14, the outer IP header, UDP 8, the data header 6, 0xFF
  # 0x03 and the protocol 4.
  if [ "$UNDERLAY" = 4 ]; then ip=52; else ip=72; fi
  len=$((0x$(f "$x" $((ip + 4)) 2)))
  icmp=$((ip + 40))
  echo "    inner IPv6: payload $len next header $((0x$(f "$x" $((ip + 6)) 1))) hop limit $((0x$(f "$x" $((ip + 7)) 1)))"
  echo "      source 0x$(f "$x" $((ip + 8)) 16) destination 0x$(f "$x" $((ip + 24)) 16)"
  echo "    ICMPv6: type $((0x$(f "$x" $icmp 1))) code $((0x$(f "$x" $((icmp + 1)) 1))) checksum $(
    [ "$(csum16 "$(f "$x" $((ip + 8)) 32)0000$(h16 $len)0000003a$(f "$x" $icmp $len)")" = 0000 ] && echo verifies || echo WRONG)"
  echo "      cur hop limit $((0x$(f "$x" $((icmp + 4)) 1))) flags 0x$(f "$x" $((icmp + 5)) 1) router lifetime $((0x$(f "$x" $((icmp + 6)) 2)))"
  o=$((icmp + 16))
  while [ $o -lt $((icmp + len)) ]; do
    t=$((0x$(f "$x" $o 1)))
    l=$((0x$(f "$x" $((o + 1)) 1) * 8))
    [ $l -gt 0 ] || break
    echo "      option type $t, $l octets: 0x$(f "$x" $o $l)"
    o=$((o + l))
  done
}

# ------------------------------------------------------------------
# The topology.

cat > /tmp/perf-startup.conf <<CONF
unix { nodaemon log /tmp/vpp.log cli-listen /run/vpp/cli.sock gid 0 }
socksvr { socket-name /run/vpp/api.sock }
$CPU
memory { main-heap-size 512M }
buffers { buffers-per-numa 65536 }
plugins {
  path $B/lib/x86_64-linux-gnu/vpp_plugins
  # Only what the scenario measures: a plugin that sizes tables per
  # worker (cgnat) does not fit this heap with WORKERS set.
  plugin default { disable }
  plugin policer_plugin.so { enable }
  plugin bng_qos_plugin.so { enable }
  plugin bng_punt_plugin.so { enable }
  plugin bng_pppoe_plugin.so { enable }
  plugin bng_l2tp_plugin.so { enable }
  # A terminated session's Router Advertisement is bng_srg's.
  plugin bng_srg_plugin.so { enable }
}
CONF

"$B/bin/vpp" -c /tmp/perf-startup.conf &
VPP_PID=$!
# A VPP that died at startup (a plugin that does not load) must end the
# run here, not leave it waiting for a socket that never comes.
until cli show version >/dev/null 2>&1; do
  kill -0 "$VPP_PID" 2>/dev/null || { echo "vpp did not start" >&2; exit 1; }
  sleep 1
done

cli create packet-generator interface pg0
cli create packet-generator interface pg1
cli create packet-generator interface pg2
cli create packet-generator interface pg3 csum-offload-enabled
for i in pg0 pg1 pg2 pg3; do cli set interface state $i up; done
cli set interface ip address pg0 10.1.1.1/24
cli set interface ip address pg0 2001:db8:1::1/64
cli set interface ip address pg2 10.2.0.1/24
cli set interface ip address pg2 2001:db8:2::1/64
cli set ip neighbor pg2 10.2.0.2 02:00:00:00:00:04 static
cli set ip neighbor pg2 2001:db8:2::2 02:00:00:00:00:04 static
mac() { cli show hardware-interfaces "$1" | grep -oE "([0-9a-f]{2}:){5}[0-9a-f]{2}" | head -1; }
MAC0=$(mac pg0); MAC0HEX=${MAC0//:/}
MAC1=$(mac pg1); MAC1HEX=${MAC1//:/}
MAC2=$(mac pg2); MAC2HEX=${MAC2//:/}
MAC3=$(mac pg3); MAC3HEX=${MAC3//:/}

if [ "$UNDERLAY" = 4 ]; then
  cli set interface ip address pg1 10.0.0.1/24
  cli set interface ip address pg3 10.3.0.1/24
  cli set ip neighbor pg1 10.0.0.2 02:00:00:00:00:03 static
  cli set ip neighbor pg3 10.3.0.2 02:00:00:00:00:05 static
  LOCAL_A=10.0.0.1; PEER_A=10.0.0.2; LOCAL3_A=10.3.0.1; PEER3_A=10.3.0.2
  LOCAL=0a000001; PEER=0a000002
  OTHER=0a000063 # 10.0.0.99, nobody's peer
else
  cli set interface ip address pg1 2001:db8:a::1/64
  cli set interface ip address pg3 2001:db8:b::1/64
  cli set ip neighbor pg1 2001:db8:a::2 02:00:00:00:00:03 static
  cli set ip neighbor pg3 2001:db8:b::2 02:00:00:00:00:05 static
  LOCAL_A=2001:db8:a::1; PEER_A=2001:db8:a::2; LOCAL3_A=2001:db8:b::1; PEER3_A=2001:db8:b::2
  LOCAL=20010db8000a00000000000000000001; PEER=20010db8000a00000000000000000002
  OTHER=20010db8000a00000000000000000099
fi

# The tunnels: ours are ids 100 to 102, the peer's 200 to 202.
tunnel() { cli bng_l2tp tunnel "$@" | grep -oE '[0-9]+' | tail -1; }
T_ON=$(tunnel local $LOCAL_A peer $PEER_A id 100 peer-id 200 peer-port 1701)
T_OFF=$(tunnel local $LOCAL_A peer $PEER_A id 101 peer-id 201 peer-port 1701 no-checksum)
T_HW=$(tunnel local $LOCAL3_A peer $PEER3_A id 102 peer-id 202 peer-port 1701)

# One terminated session on each: ours id 1, the peer's 2, the
# subscriber 10.9.<n>.10 with the SLAAC /64 2001:db8:9<n>::/64 and the
# clamp the bng_pppoe session it is compared with has.
lns() { # tunnel n [more]
  local t=$1 n=$2; shift 2
  cli bng_l2tp session tunnel "$t" id 1 peer-id 2 client-ip 10.9.$n.10 slaac-prefix 2001:db8:9$n::/64 mss 1452 1432 "$@" | grep -oE '[0-9]+' | tail -1
}
S_ON=$(lns "$T_ON" 0)
S_OFF=$(lns "$T_OFF" 1)
S_HW=$(lns "$T_HW" 2)

# The PPPoE sessions on pg0: id 1 terminated, ids 2 and 3 handed off to
# the OFF and the ON tunnel. A handed-off session is programmed as a
# control plane does it: the session first, the tunnel half naming it,
# then the session again with the tunnel half's index.
pppoe() { # id mac-last-octet [more]
  local id=$1 m=$2; shift 2
  cli bng_pppoe session id "$id" client-mac 02:00:00:00:00:$m local-mac "$MAC0" interface pg0 "$@" | grep -oE '[0-9]+' | tail -1
}
pppoe 1 02 client-ip 10.1.1.10 slaac-prefix 2001:db8:1::/64 client-ip6 2001:db8:1::10 mtu 1492 mss 1452 1432 >/dev/null
P_OFF=$(pppoe 2 12 mtu 1492)
P_ON=$(pppoe 3 13 mtu 1492)
B_OFF=$(cli bng_l2tp session tunnel "$T_OFF" id 10 peer-id 20 access "$P_OFF" | grep -oE '[0-9]+' | tail -1)
B_ON=$(cli bng_l2tp session tunnel "$T_ON" id 10 peer-id 20 access "$P_ON" | grep -oE '[0-9]+' | tail -1)
pppoe 2 12 mtu 1492 bridge "$B_OFF" >/dev/null
pppoe 3 13 mtu 1492 bridge "$B_ON" >/dev/null

cli show bng_l2tp tunnels
cli show bng_l2tp sessions
cli show bng_pppoe sessions

# ------------------------------------------------------------------
# The frames of the measured rows, 300 octets each.

# A PPPoE session frame from a client: VER 1 TYPE 1 CODE 0, the
# session id, LENGTH, then the PPP frame (rfc2516 section 4).
pppoe_frame() { # mac-last-octet id ppp-hex
  eth "$MAC0HEX" 0200000000$1 8864 "1100$(h16 "$2")$(h16 $((${#3} / 2)))$3"
}
PPPOE4=$(pppoe_frame 02 1 "0021$(inner4 0a01010a 0a020002 278)")
PPPOE6=$(pppoe_frame 02 1 "0057$(inner6 20010db8000100000000000000000010 20010db8000200000000000000000002 278)")
BRIDGE_UP_OFF=$(pppoe_frame 12 2 "0021$(inner4 0a630001 0a020002 278)")
BRIDGE_UP_ON=$(pppoe_frame 13 3 "0021$(inner4 0a630001 0a020002 278)")

# From the peer to the OFF tunnel's terminated session (ids 101, 1) and
# to its bridged one (101, 10): flags 0x0002, 0xFF 0x03, the protocol.
IN=$((300 - 14 - OUTER - 6 - 4))
LNS_DATA4=$(from_peer 0002 101 1 "ff030021$(inner4 0a09010a 0a020002 $IN)")
LNS_DATA6=$(from_peer 0002 101 1 "ff030057$(inner6 20010db8009100000000000000000010 20010db8000200000000000000000002 $IN)")
BRIDGE_DOWN=$(from_peer 0002 101 10 "ff030021$(inner4 0a020002 0a630001 $IN)")

pppoe4_stream() { raw_stream "$1" pg0 "$PPPOE4" "${2:-}" "${3:-}" "${4:-}"; }
pppoe6_stream() { raw_stream "$1" pg0 "$PPPOE6" "${2:-}" "${3:-}" "${4:-}"; }
lns4_stream() { raw_stream "$1" pg1 "$LNS_DATA4" "${2:-}" "${3:-}" "${4:-}"; }
lns6_stream() { raw_stream "$1" pg1 "$LNS_DATA6" "${2:-}" "${3:-}" "${4:-}"; }
bridge_up_off_stream() { raw_stream "$1" pg0 "$BRIDGE_UP_OFF" "${2:-}" "${3:-}" "${4:-}"; }
bridge_up_on_stream() { raw_stream "$1" pg0 "$BRIDGE_UP_ON" "${2:-}" "${3:-}" "${4:-}"; }
bridge_down_stream() { raw_stream "$1" pg1 "$BRIDGE_DOWN" "${2:-}" "${3:-}" "${4:-}"; }

# What a peer sends from its link-local address inside a session (osvbng
# ADR 0087 point 24): fe80::10 to the all-routers group.
LL_PEER=fe800000000000000000000000000010
UNSPEC=00000000000000000000000000000000
ALL_ROUTERS=ff020000000000000000000000000002
# A Router Solicitation (rfc4861 4.1: type 133, code 0, four reserved
# octets, then options) inside the data message of a session: tunnel-id
# session-id source [hop limit] [options] [bad checksum]. It is as long
# as it is, 100 octets over IPv4 with no option: a solicitation has
# nothing to fill.
rs_frame() {
  local dst=${RS_DST:-$ALL_ROUTERS}
  from_peer 0002 "$1" "$2" "ff030057$(ip6 "$3" "$dst" 3a "$(icmp6 "$3" "$dst" 85 00 "00000000${5:-}" "${6:-}")" 60000000 "${4:-ff}")"
}
# The same source with something that is not a solicitation, 300
# octets: an Echo Request (rfc4443 4.1), which takes every compare of
# the test a solicitation passes but the last.
LNS_LL6=$(from_peer 0002 101 1 "ff030057$(ip6 "$LL_PEER" "$ALL_ROUTERS" 3a "$(icmp6 "$LL_PEER" "$ALL_ROUTERS" 80 00 "00010001$(zeros $((IN - 48)))")")")
LNS_RS=$(rs_frame 101 1 "$LL_PEER")
lns6_ll_stream() { raw_stream "$1" pg1 "$LNS_LL6" "${2:-}" "${3:-}" "${4:-}"; }
lns_rs_stream() { raw_stream "$1" pg1 "$LNS_RS" "${2:-}" "${3:-}" "${4:-}"; }

# Routed packets toward a subscriber, into pg2: name rate worker limit
# with DST4 or DST6 set by the caller.
to4_stream() {
  cli packet-generator new "name $1 limit ${4:-0} ${2:+rate $2} ${3:+worker $3} node ethernet-input source pg2 size ${SIZE:-300}-${SIZE:-300} data { IP4: 02:00:00:00:00:04 -> $MAC2 UDP: 10.2.0.2 -> $DST4 UDP: 2000 -> 1000 incrementing $((${SIZE:-300} - 100)) }"
}
to6_stream() {
  cli packet-generator new "name $1 limit ${4:-0} ${2:+rate $2} ${3:+worker $3} node ethernet-input source pg2 size ${SIZE:-300}-${SIZE:-300} data { IP6: 02:00:00:00:00:04 -> $MAC2 UDP: 2001:db8:2::2 -> $DST6 UDP: 2000 -> 1000 incrementing $((${SIZE:-300} - 100)) }"
}

# ------------------------------------------------------------------
# The measured rows (docs/PERF.md of bng_l2tp reads them).

l2tp_rows() {
  local in=bng-l2tp-input$UNDERLAY rw=ip$UNDERLAY-rewrite

  echo "===== bng_pppoe's own rows on this build (the base of every delta)"
  measure pppoe-decap4 pppoe4_stream bng-pppoe-input ethernet-input bng-punt-pppoe-sess ip4-input
  measure pppoe-decap6 pppoe6_stream bng-pppoe-input
  DST4=10.1.1.10 measure pppoe-encap4 to4_stream bng-pppoe-encap4 ip4-lookup pg0-output
  DST6=2001:db8:1::10 measure pppoe-encap6 to6_stream bng-pppoe-encap6 ip6-lookup pg0-output

  echo "===== LNS decap, IPv$UNDERLAY underlay"
  measure lns-decap4 lns4_stream $in ip$UNDERLAY-local ip$UNDERLAY-udp-lookup ip4-input ip4-lookup
  measure lns-decap6 lns6_stream $in

  echo "===== LNS encap, IPv$UNDERLAY underlay"
  if [ "$UNDERLAY" = 4 ]; then
    DST4=10.9.1.10 measure lns-encap4-checksum-off to4_stream bng-l2tp-encap4 ip4-lookup $rw pg1-output
    DST6=2001:db8:91::10 measure lns-encap6-checksum-off to6_stream bng-l2tp-encap6 ip6-lookup $rw pg1-output
  fi
  DST4=10.9.0.10 measure lns-encap4-checksum-node to4_stream bng-l2tp-encap4 ip4-lookup $rw pg1-output
  DST6=2001:db8:90::10 measure lns-encap6-checksum-node to6_stream bng-l2tp-encap6 ip6-lookup $rw pg1-output
  DST4=10.9.2.10 measure lns-encap4-checksum-port to4_stream bng-l2tp-encap4 ip4-lookup $rw pg3-output
  DST6=2001:db8:92::10 measure lns-encap6-checksum-port to6_stream bng-l2tp-encap6 ip6-lookup $rw pg3-output

  echo "===== the LAC bridge, IPv$UNDERLAY underlay"
  [ "$UNDERLAY" = 4 ] && measure bridge-up-checksum-off bridge_up_off_stream bng-pppoe-input bng-l2tp-bridge-encap $rw pg1-output
  measure bridge-up-checksum-node bridge_up_on_stream bng-pppoe-input bng-l2tp-bridge-encap $rw pg1-output
  measure bridge-down bridge_down_stream $in bng-pppoe-bridge-encap pg0-output

  # After every row that was here before them, so those read as they
  # did. The first is what the test for a solicitation costs a packet
  # that reaches it and is not one; the lns-decap6 row above has a
  # global source and never reaches it. The second is a solicitation
  # flood from one session: all but one a second end at the session's
  # intake limit in bng-srg-l2tp-rs.
  echo "===== LNS decap, an inner link-local source and a Router Solicitation, IPv$UNDERLAY underlay"
  measure lns-decap6-link-local lns6_ll_stream $in
  cli bng srg group grow vmac 02:00:5e:00:01:0b
  cli bng srg state grow active
  cli bng srg ra l2tp-session "$S_OFF" group grow interval 600 mtu 1492 prefix 2001:db8:91::/64 on-link autonomous
  ERRORS="$ERRORS|bng-srg" measure lns-rs lns_rs_stream $in bng-srg-l2tp-rs
  cli bng srg ra l2tp-session "$S_OFF" del
  cli bng srg group grow del
  cli show memory main-heap | head -3
}

# The handoff, with workers: the OFF tunnel's terminated session gets a
# policer in each direction above any load the rig offers, so each of
# its packets is its owner's, and every worker sends. The sender side's
# enqueue is in the node's row on the other threads, the owner's second
# pass in its own; with every sender paced the queue keeps up and the
# two rows are the two halves of the handoff (design/qos.md reads its
# own the same way).
l2tp_handoff_rows() {
  local in=bng-l2tp-input$UNDERLAY w load rate
  local wide="400000000 800000000 64000000 64000000"
  local own
  [ "$WORKERS" -ge 2 ] || return 0
  # One saturated stream on one worker: the two rows the handoff is a
  # rise over, the unpoliced path where a sender would have finished
  # the packet and the policed path on the session's owner.
  one() { # label stream-fn worker nodes...
    local label=$1 fn=$2 w=$3; shift 3
    echo "--- $label, saturated on worker $w"
    $fn s "" "$w"
    cli packet-generator enable
    sample "$@"
    cli packet-generator disable
    cli packet-generator delete s
  }
  echo "===== handoff: the rows it is read against"
  one lns-decap4-unpoliced lns4_stream 0 $in
  DST4=10.9.1.10 one lns-encap4-unpoliced to4_stream 0 bng-l2tp-encap4
  lns "$T_OFF" 1 up-policer $wide down-policer $wide >/dev/null
  own=$(cli show bng_l2tp sessions | grep -A8 -E "^\[$S_OFF\]" | grep -oE 'owner thread [0-9]+' | head -1 | grep -oE '[0-9]+')
  one lns-decap4-policed-on-owner lns4_stream $((own - 1)) $in
  DST4=10.9.1.10 one lns-encap4-policed-on-owner to4_stream $((own - 1)) bng-l2tp-encap4
  echo "===== handoff: every worker sends, the session's owner (thread $own) polices"
  for load in saturated paced; do
    rate=""
    [ "$load" = paced ] && rate=${HANDOFF_PPS:-2000000}
    echo "--- lns-decap4-handoff, $load on $WORKERS workers"
    for w in $(seq 0 $((WORKERS - 1))); do lns4_stream "d$w" "$rate" "$w"; done
    cli packet-generator enable
    sample $in ip4-lookup
    cli packet-generator disable
    for w in $(seq 0 $((WORKERS - 1))); do cli packet-generator delete "d$w"; done
    echo "--- lns-encap4-handoff, $load on $WORKERS workers"
    for w in $(seq 0 $((WORKERS - 1))); do DST4=10.9.1.10 to4_stream "e$w" "$rate" "$w"; done
    cli packet-generator enable
    sample bng-l2tp-encap4 ip4-lookup
    cli packet-generator disable
    for w in $(seq 0 $((WORKERS - 1))); do cli packet-generator delete "e$w"; done
  done
  lns "$T_OFF" 1 >/dev/null
}

# ------------------------------------------------------------------
# The byte checks both underlays share.

l2tp_checks() {
  local x

  echo "===== byte checks: what the transmit nodes write"
  echo "--- a terminated session's data, the checksum $([ "$UNDERLAY" = 4 ] && echo off || echo "always on over IPv6")"
  echo "    expect: T 0 L 0 S 0 O 0 P 0 Ver 2, the peer's ids 201 and 2, source and destination port 1701, PPP 0xff030021"
  DST4=10.9.1.10 capture pg1 to4_stream
  explain "$(frame 0)"
  echo "--- the same on the tunnel whose checksum is computed in the node"
  echo "    expect: a UDP checksum that verifies; the peer's ids 200 and 2"
  DST4=10.9.0.10 capture pg1 to4_stream
  explain "$(frame 0)"
  if [ "$UNDERLAY" = 4 ]; then
    echo "--- the IPv4 identification of two packets in a row differs"
    echo "    0x$(f "$(frame 0)" 18 2) then 0x$(f "$(frame 1)" 18 2)"
  fi
  echo "--- an inner IPv6 packet: PPP 0xff030057"
  DST6=2001:db8:90::10 capture pg1 to6_stream
  explain "$(frame 0)"

  echo "--- a session and a tunnel with a DSCP (rfc3308): EF on the session's data, CS6 on the tunnel's control"
  echo "    expect: tos or traffic class 0xb8 on the data, 0xc0 on the control message"
  T_DS=$(tunnel local $LOCAL_A peer $PEER_A id 110 peer-id 210 peer-port 1701 control-dscp 48)
  cli bng_l2tp session tunnel "$T_DS" id 1 peer-id 2 client-ip 10.9.5.10 slaac-prefix 2001:db8:95::/64 dscp 46 >/dev/null
  DST4=10.9.5.10 capture pg1 to4_stream
  explain "$(frame 0)"
  rm -f "$CAP"
  cli packet-generator capture pg1 pcap "$CAP" count 1 >/dev/null
  # An SCCRQ-shaped control header: T L S set, Length 12, tunnel id 0,
  # session id 0, Ns 0, Nr 0; what follows is the control plane's.
  cli bng_l2tp send tunnel "$T_DS" hex c802000c0000000000000000
  sleep 1
  cli packet-generator capture pg1 disable >/dev/null 2>&1 || true
  explain "$(frame 0)"
  echo "--- return traffic of the marked session with another DSCP is decapsulated (the outer DSCP is never read)"
  ds_in() { raw_stream "$1" pg1 "$(marked_in)" "${2:-}" "${3:-}" "${4:-}"; }
  marked_in() {
    local msg="0002$(h16 110)$(h16 1)ff030021$(inner4 0a09050a 0a020002 100)"
    if [ "$UNDERLAY" = 4 ]; then
      eth "$MAC1HEX" 020000000003 0800 "$(ip4 "$PEER" "$LOCAL" 11 "$(udp0 1701 1701 "$msg")" 28)"
    else
      eth "$MAC1HEX" 020000000003 86dd "$(ip6 "$PEER" "$LOCAL" 11 "$(udp6 "$PEER" "$LOCAL" 1701 1701 "$msg")" 62800000)"
    fi
  }
  show_counters "decapsulated despite DSCP AF11 outside" ds_in

  echo "--- a control message on the tunnel whose data checksum is off: control is always checksummed (rfc2661 8.1)"
  rm -f "$CAP"
  cli packet-generator capture pg1 pcap "$CAP" count 1 >/dev/null
  cli bng_l2tp send tunnel "$T_OFF" hex c802000c0000000000000000
  sleep 1
  cli packet-generator capture pg1 disable >/dev/null 2>&1 || true
  explain "$(frame 0)"
  echo "--- a PPP frame the control plane sends for a session: the Priority bit, 0xFF 0x03 in front of the protocol"
  echo "    expect: P 1; PPP 0xff03c021"
  rm -f "$CAP"
  cli packet-generator capture pg1 pcap "$CAP" count 1 >/dev/null
  # LCP Configure-Request, identifier 1, no options.
  cli bng_l2tp send session "$S_OFF" hex c02101010004
  sleep 1
  cli packet-generator capture pg1 disable >/dev/null 2>&1 || true
  explain "$(frame 0)"

  echo "--- a session that sequences (rfc2661 5.4, Sequencing Required): S 1, Ns from 0, Nr 0"
  T_SEQ=$(tunnel local $LOCAL_A peer $PEER_A id 111 peer-id 211 peer-port 1701)
  cli bng_l2tp session tunnel "$T_SEQ" id 1 peer-id 2 client-ip 10.9.6.10 sequence >/dev/null
  DST4=10.9.6.10 capture pg1 to4_stream
  explain "$(frame 0)"
  explain "$(frame 1)"

  echo "===== byte checks: the LAC bridge"
  echo "--- upstream: the PPPoE client's frame behind the data header, the bridged session's peer ids 201 and 20"
  capture pg1 bridge_up_off_stream
  explain "$(frame 0)"
  echo "--- downstream: the PPPoE frame rebuilt for the client (rfc2516 section 4)"
  capture pg0 bridge_down_stream
  x=$(frame 0)
  echo "    destination $(f "$x" 0 6) source $(f "$x" 6 6) type 0x$(f "$x" 12 2) VER/TYPE 0x$(f "$x" 14 1) CODE 0x$(f "$x" 15 1) session id $((0x$(f "$x" 16 2))) LENGTH $((0x$(f "$x" 18 2))) PPP protocol 0x$(f "$x" 20 2)"
  echo "    expect: destination 020000000012, session id 2, LENGTH the PPP frame's $((IN + 2)), protocol 0x0021 (the 0xFF 0x03 the LNS sent is not PPPoE's)"

  echo "--- Ns follows the LNS (rfc2661 5.4): none before the LNS sends any"
  capture pg1 bridge_up_off_stream
  explain "$(frame 0)"
  echo "--- the LNS sends data with Ns: ours carry Ns from 0"
  seq_down() { raw_stream "$1" pg1 "$(from_peer 0802 101 10 "00070000ff030021$(inner4 0a020002 0a630001 100)")" "${2:-}" "${3:-}" "${4:-}"; }
  show_counters "a data message with S, Ns 7 and Nr 0 is bridged, neither acted on" seq_down
  capture pg1 bridge_up_off_stream
  explain "$(frame 0)"
  echo "--- the LNS sends data without Ns: ours stop"
  show_counters "bridged" bridge_down_stream
  capture pg1 bridge_up_off_stream
  explain "$(frame 0)"
  echo "--- the LNS sends data with Ns again: ours continue from where they stopped"
  show_counters "bridged" seq_down
  capture pg1 bridge_up_off_stream
  explain "$(frame 0)"
  cli show bng_l2tp sessions | grep -E "^\[$B_OFF\]" | sed 's/^/    /'

  echo "===== byte checks: what the input accepts and drops"
  shape() { # label flags extra-header ppp
    local fr
    fr=$(from_peer "$2" 101 1 "$3$4$(inner4 0a09010a 0a020002 100)")
    s() { raw_stream "$1" pg1 "$fr" "${2:-}" "${3:-}" "${4:-}"; }
    show_counters "$1" s
  }
  # The Length field is the whole message: the header, 0xFF 0x03, the
  # protocol and the 100 octet packet.
  echo "    expect each of these twenty counted as decapsulated"
  shape "the Length bit: flags 0x4002, Length 112 before the ids" 40020070 "" ff030021
  shape "Ns and Nr: flags 0x0802, skipped" 0802 00050000 ff030021
  shape "an offset pad of four octets: flags 0x0202, skipped" 0202 000411223344 ff030021
  shape "the Priority bit: flags 0x0102, ignored" 0102 "" ff030021
  shape "no address and control octets (rfc1662 3.2)" 0002 "" 0021
  shape "a compressed protocol field (rfc1661 6.5)" 0002 "" ff0321
  echo "    expect each of these twenty dropped by the counter named"
  shape "Ver 3 (L2TPv3 over UDP): dropped, Ver is not 2" 0003 "" ff030021
  shape "Ver 1 (L2F): dropped, Ver is not 2" 0001 "" ff030021
  nosess() { raw_stream "$1" pg1 "$(from_peer 0002 101 77 "ff030021$(inner4 0a09010a 0a020002 100)")" "${2:-}" "${3:-}" "${4:-}"; }
  show_counters "a session id nobody holds: no session" nosess
  port() { raw_stream "$1" pg1 "$(from_peer 0002 101 1 "ff030021$(inner4 0a09010a 0a020002 100)" 4000)" "${2:-}" "${3:-}" "${4:-}"; }
  show_counters "the peer's address from another port than the tunnel's: not from the peer" port
  spoof() { raw_stream "$1" pg1 "$(from_peer 0002 101 1 "ff030021$(inner4 0a090163 0a020002 100)")" "${2:-}" "${3:-}" "${4:-}"; }
  show_counters "an inner source that is not the session's: spoofed" spoof

  echo "===== control: the redirect filter (osvbng ADR 0080)"
  echo "    expect: punted for the tunnel; dropped for a tunnel id nobody holds; tunnel id zero dropped with no circuit"
  # A control header alone (rfc2661 3.1): T, L and S set, Length 12, the
  # tunnel id, session id 0, Ns 0 and Nr 0.
  ctl() { raw_stream "$1" pg1 "$(from_peer c802000c "$CTL_TID" 0 "00000000")" "${2:-}" "${3:-}" "${4:-}"; }
  CTL_TID=101 show_counters "a control message for a tunnel held here" ctl
  # A tunnel whose peer has not answered yet: no peer id, no peer port.
  # Its peer answers from a port of its own (rfc2661 8.1), and the
  # punt says which.
  T_PORT=$(tunnel local $LOCAL_A peer $PEER_A id 115)
  ctl_port() { raw_stream "$1" pg1 "$(from_peer c802000c 115 0 "00000000" 4000)" "${2:-}" "${3:-}" "${4:-}"; }
  show_counters "a control message from port 4000 for a tunnel whose peer port is not learned" ctl_port
  echo "    expect: protocol 4 kind 1 handle $T_PORT length 32; sender 0x$PEER, zero filled to 16 octets, port 4000 ip6 $([ "$UNDERLAY" = 4 ] && echo 0 || echo 1); then L2TP 0xc802000c0073000000000000"
  last_punts
  CTL_TID=999 show_counters "a control message for a tunnel nobody holds" ctl
  CTL_TID=0 show_counters "tunnel id zero with no circuit at the address" ctl
  cli bng_l2tp circuit local $LOCAL_A peer $([ "$UNDERLAY" = 4 ] && echo 10.0.0.0/24 || echo 2001:db8:a::/64) setup-rate 5 5 >/dev/null
  CTL_TID=0 show_counters "tunnel id zero at a circuit from one of its peers, limited to 5 a second: 5 punted of 20" ctl
  cli bng_l2tp circuit local $LOCAL_A peer $([ "$UNDERLAY" = 4 ] && echo 10.77.0.0/24 || echo 2001:db8:77::/64) >/dev/null
  CTL_TID=0 show_counters "the same from a source outside the circuit's peers" ctl
  tunnel local $LOCAL_A peer $PEER_A id 101 peer-id 201 peer-port 1701 no-checksum control-rate 5 5 >/dev/null
  CTL_TID=101 show_counters "the tunnel limited to 5 a second: 5 punted of 20, the rest its own counter's" ctl
  cli show bng_l2tp tunnels | grep -A3 -E "^\[$T_OFF\]" | sed 's/^/    /'
  cli show bng_l2tp circuits | sed 's/^/    /'
  cli show bng_punt stats | sed 's/^/    /'

  echo "===== a terminated session's QoS (osvbng ADR 0079 point 6)"
  T_QOS=$(tunnel local $LOCAL_A peer $PEER_A id 114 peer-id 214 peer-port 1701)
  qos() { cli bng_l2tp session tunnel "$T_QOS" id 1 peer-id 2 client-ip 10.9.9.10 "$@" >/dev/null; }
  qos_in() { raw_stream "$1" pg1 "$(from_peer 0002 114 1 "ff030021$(inner4 0a09090a 0a020002 250)")" "${2:-}" "${3:-}" "${4:-}"; }
  qos_out() { DST4=10.9.9.10 to4_stream "$@"; }
  echo "--- a scheduler above the load: every packet is queued, released into the routed path and leaves whole"
  echo "    expect: queued by the scheduler and sent to the routed path, eight each; the frame as an unshaped one"
  qos down-scheduler 400000000 64000000 64000000
  cli clear errors
  capture pg1 qos_out
  explain "$(frame 0)"
  cli show errors | grep -E "$ERRORS" | sed 's/^/    /' || true
  echo "--- policers far below the load: both directions dropped by the session's policer but for the burst"
  qos up-policer 64 128 2000 2000 down-policer 64 128 2000 2000
  show_counters "upstream" qos_in
  show_counters "downstream" qos_out
  cli show bng_l2tp sessions | grep -A8 -E "^\[[0-9]+\] tunnel $T_QOS " | sed 's/^/    /'

  # Before the echo's section, so that nothing but an RA leaves pg1 by
  # itself here. The group holds no circuit: its virtual MAC is the
  # RA's source, fe80::5eff:fe00:109 by EUI-64. With an interval of 600
  # the burst's RAs are 16 seconds apart, so a three second window
  # holds what a call sent at once and nothing the timer did.
  echo "===== an L2TP link's Router Advertisement (bng_srg; osvbng ADR 0087 point 6)"
  T_RA=$(tunnel local $LOCAL_A peer $PEER_A id 115 peer-id 215 peer-port 1701)
  S_RA=$(cli bng_l2tp session tunnel "$T_RA" id 1 peer-id 2 client-ip 10.9.10.10 slaac-prefix 2001:db8:9a::/64 | grep -oE '[0-9]+' | tail -1)
  ra() { cli bng srg ra l2tp-session "$S_RA" group gra interval 600 dns 2001:db8::53 prefix 2001:db8:9a::/64 valid 2592000 preferred 604800 on-link autonomous "$@"; }
  cli bng srg group gra vmac 02:00:5e:00:01:09
  cli bng srg state gra active
  echo "--- the add sends the first RA at once and starts the burst: the frame the session's peer receives"
  echo "    expect: two frames. P 1, the peer's ids 215 and 2, PPP 0xff030057; next header 58, hop limit 255,"
  echo "      source 0xfe8000000000000000005efffe000109, destination 0xff020000000000000000000000000001;"
  echo "      type 134 code 0, a checksum that verifies, cur hop limit 64, flags 0xc0, router lifetime 1800;"
  echo "      options 5 (MTU 1492, 0x05010000000005d4), 25 (RDNSS) and 3 (2001:db8:9a::/64, L and A 0xc0), and none of type 1"
  capture_cmd pg1 2 3 ra mtu 1492
  echo "    frames: $(frames)"
  x=$(frame 0)
  explain "$x"
  explain_ra "$x"
  echo "--- the same add again changes nothing and restarts no burst"
  echo "    expect: no frame"
  capture_cmd pg1 1 3 ra mtu 1492
  echo "    frames: $(frames)"
  echo "--- a change applies in place and restarts the burst"
  echo "    expect: two frames, the MTU option 0x0501000000000578"
  capture_cmd pg1 2 3 ra mtu 1400
  echo "    frames: $(frames)"
  explain_ra "$(frame 0)"
  echo "--- the group backup: a change sends nothing; active again, the burst starts"
  echo "    expect: no frame, then one with the MTU option 0x05010000000005d4"
  cli bng srg state gra backup
  capture_cmd pg1 1 3 ra mtu 1492
  echo "    frames: $(frames)"
  capture_cmd pg1 1 3 cli bng srg state gra active
  echo "    frames: $(frames)"
  explain_ra "$(frame 0)"
  cli show bng srg ra | sed 's/^/    /'
  echo "--- the session deleted under its RA state: the RA is dropped by the index check and counted, and nothing leaves"
  echo "    expect: no frame; two dropped, the index names no tunnel or terminated session"
  cli bng_l2tp session del tunnel "$T_RA" id 1
  cli clear errors
  capture_cmd pg1 1 3 ra mtu 1400
  echo "    frames: $(frames)"
  cli show errors | grep -E "$ERRORS" | sed 's/^/    /' || true
  echo "--- the RA state deleted, and deleted again; a link with no group or no MTU is refused"
  ra del
  ra del
  cli bng srg ra l2tp-session "$S_RA" interval 600 mtu 1492 || true
  cli bng srg ra l2tp-session "$S_RA" group gra interval 600 || true
  cli show bng srg ra | sed 's/^/    /'
  cli bng srg group gra del

  # Also before the echo's section, for the same reason. Every answer
  # here is the session's multicast RA, so the times matter: one is due
  # up to half a second after its solicitation and never sooner than
  # three seconds after the session's last, and each one sent puts the
  # unsolicited timer 16 seconds out, then (after the third) at least
  # 198. The steps are spaced so that a window holds what its
  # solicitation caused and nothing the timer did.
  echo "===== a Router Solicitation inside an L2TP session (bng_srg; osvbng ADR 0087 points 24 and 25)"
  T_RS=$(tunnel local $LOCAL_A peer $PEER_A id 116 peer-id 216 peer-port 1701)
  S_RS=$(cli bng_l2tp session tunnel "$T_RS" id 1 peer-id 2 client-ip 10.9.11.10 slaac-prefix 2001:db8:9b::/64 | grep -oE '[0-9]+' | tail -1)
  cli bng srg group grs vmac 02:00:5e:00:01:0a
  cli bng srg state grs active
  # One solicitation, or a flood: frame count [pps].
  rs_send() {
    raw_stream rs pg1 "$1" "${3:-100}" "" "$2"
    cli packet-generator enable
  }
  rs_end() {
    cli packet-generator disable
    cli packet-generator delete rs
  }
  rs_counters() { cli show errors | grep -E "bng-l2tp|bng-srg" | sed 's/^/    /' || true; }
  # Twenty of one frame, with what bng_l2tp and bng_srg counted.
  rs_shape() { # label frame
    local fr=$2
    s() { raw_stream "$1" pg1 "$fr" "${2:-}" "${3:-}" "${4:-}"; }
    ERRORS="$ERRORS|bng-srg" show_counters "$1" s
  }
  capture_cmd pg1 2 4 cli bng srg ra l2tp-session "$S_RS" group grs interval 600 mtu 1492 dns 2001:db8::53 prefix 2001:db8:9b::/64 valid 2592000 preferred 604800 on-link autonomous
  echo "    frames at the add: $(frames)"

  echo "--- a solicitation from the peer's link-local is answered by multicast into the session within half a second"
  echo "    expect: one frame. P 1, the peer's ids 216 and 2, PPP 0xff030057; next header 58, hop limit 255,"
  echo "      source 0xfe8000000000000000005efffe00010a, destination 0xff020000000000000000000000000001;"
  echo "      type 134 code 0, a checksum that verifies, cur hop limit 64, flags 0xc0, router lifetime 1800;"
  echo "      options 5 (MTU 1492), 25 (RDNSS) and 3 (2001:db8:9b::/64, L and A 0xc0), and none of type 1;"
  echo "      one handed to bng_srg and one handed to the RA sender"
  cli clear errors
  capture_cmd pg1 2 2 rs_send "$(rs_frame 116 1 "$LL_PEER")" 1
  rs_end
  echo "    frames: $(frames)"
  x=$(frame 0)
  explain "$x"
  explain_ra "$x"
  rs_counters

  echo "--- a solicitation that is not this router's: twenty to a group other than all-routers and all-nodes dropped, to another"
  echo "    destination; one to a link-local unicast that is not the group's dropped on the main thread, to another link-local"
  RS_DST=ff020000000000000000000000000016 rs_shape "the destination ff02::16" "$(RS_DST=ff020000000000000000000000000016 rs_frame 116 1 "$LL_PEER")"
  capture_cmd pg1 1 2 rs_send "$(RS_DST=fe800000000000000000000000000099 rs_frame 116 1 "$LL_PEER")" 1
  rs_end
  echo "    frames: $(frames)"
  cli show bng srg ra | grep "another link-local" | sed 's/^/    /' || true
  sleep 1
  echo "--- what rfc4861 6.1.1 discards: twenty of each handed to bng_srg; the session's limit comes before the checksum, so the"
  echo "    first of a second is dropped failing rfc4861 validation and the rest of that second over the per-session intake limit"
  rs_shape "hop limit 254" "$(rs_frame 116 1 "$LL_PEER" fe)"
  rs_shape "a checksum that does not verify" "$(rs_frame 116 1 "$LL_PEER" ff "" bad)"
  rs_shape "an option of length zero" "$(rs_frame 116 1 "$LL_PEER" ff 0100000000000000)"
  rs_shape "the unspecified source with a Source Link-Layer Address option" "$(rs_frame 116 1 "$UNSPEC" ff 0101020000000010)"
  echo "--- a session with no RA: twenty dropped, a session without RA parameters"
  rs_shape "the solicitation of a session nothing advertises on" "$(rs_frame 101 1 "$LL_PEER")"

  echo "--- a solicitation from the unspecified address with no option is answered the same way"
  echo "    expect: one frame, to 0xff020000000000000000000000000001"
  capture_cmd pg1 2 2 rs_send "$(rs_frame 116 1 "$UNSPEC")" 1
  rs_end
  echo "    frames: $(frames)"
  explain_ra "$(frame 0)"

  echo "--- a solicitation with a Source Link-Layer Address option, sent inside three seconds of that answer: the option is not read,"
  echo "    and the answer waits for the session's MIN_DELAY_BETWEEN_RAS"
  echo "    expect: one frame, with no option of type 1"
  capture_cmd pg1 2 4 rs_send "$(rs_frame 116 1 "$LL_PEER" ff 0101020000000010)" 1
  rs_end
  echo "    frames: $(frames)"
  explain_ra "$(frame 0)"

  echo "--- a flood from the session, 250 solicitations in two and a half seconds: one answer in three seconds"
  echo "    expect: two frames in seven seconds, 3000 ms apart or more: the answer to the first and the answer to those after it,"
  echo "      at the session's floor; 250 handed to bng_srg, of which three or four handed to the RA sender (one a second)"
  echo "      and the rest dropped over the per-session intake limit"
  sleep 3
  cli clear errors
  capture_cmd pg1 4 7 rs_send "$(rs_frame 116 1 "$LL_PEER")" 250
  rs_end
  echo "    frames: $(frames), the second $(frame_gap) ms after the first"
  rs_counters

  echo "--- the group backup: no answer, and the solicitation counted on the link (Backup)"
  echo "    expect: no frame; Backup 1"
  cli bng srg state grs backup
  capture_cmd pg1 1 2 rs_send "$(rs_frame 116 1 "$LL_PEER")" 1
  rs_end
  echo "    frames: $(frames)"
  cli show bng srg ra | sed 's/^/    /'
  cli bng srg ra l2tp-session "$S_RS" del
  cli bng_l2tp session del tunnel "$T_RS" id 1
  cli bng srg group grs del

  echo "===== the offloaded echo of a terminated session"
  T_ECHO=$(tunnel local $LOCAL_A peer $PEER_A id 112 peer-id 212 peer-port 1701)
  S_ECHO=$(cli bng_l2tp session tunnel "$T_ECHO" id 1 peer-id 2 client-ip 10.9.7.10 echo 2 misses 3 tx-magic 0x1234 rx-magic 0x5678 group g1 | grep -oE '[0-9]+' | tail -1)
  echo "--- an Echo-Request from the peer is answered with the Priority bit and our magic"
  echo "    expect: P 1; PPP 0xff03c021, then code 0x0a and magic 0x00001234"
  echo_in() { raw_stream "$1" pg1 "$(from_peer 0002 112 1 "ff03c0210901000800005678")" "${2:-}" "${3:-}" "${4:-}"; }
  capture pg1 echo_in
  x=$(frame 0)
  explain "$x"
  [ -n "$x" ] && echo "    LCP: 0x${x: -16}"
  echo "--- silence: requests leave on the interval with the Priority bit, the miss count reaches the limit and the event is counted"
  rm -f "$CAP"
  cli packet-generator capture pg1 pcap "$CAP" count 2 >/dev/null
  sleep 12
  cli packet-generator capture pg1 disable >/dev/null 2>&1 || true
  x=$(frame 0)
  explain "$x"
  [ -n "$x" ] && echo "    LCP: 0x${x: -16}"
  cli show bng_l2tp sessions | grep -A3 -E "^\[$S_ECHO\]" | sed 's/^/    /'
  echo "--- the group backup: nothing answered, the state held at zero"
  cli bng_l2tp group g1 backup
  show_counters "echoes dropped, group is backup" echo_in
  cli show bng_l2tp sessions | grep -A3 -E "^\[$S_ECHO\]" | sed 's/^/    /'
  cli show bng_l2tp groups | sed 's/^/    /'
  cli bng_l2tp group g1 active
}

l2tp_teardown() {
  cli bng_pppoe session del id 2 client-mac 02:00:00:00:00:12
  cli bng_l2tp session del tunnel "$T_OFF" id 10
  cli bng_l2tp session del tunnel "$T_OFF" id 1
  echo "--- a tunnel that still holds sessions is refused, an empty one goes, and a second delete succeeds"
  cli bng_l2tp tunnel del local $LOCAL_A id 100 || true
  cli bng_l2tp tunnel del local $LOCAL_A id 101
  cli bng_l2tp tunnel del local $LOCAL_A id 101
  cli show bng_l2tp tunnels | grep -E "tunnel\(s\)"
  cli show bng_l2tp sessions | grep -E "session\(s\)"
}
