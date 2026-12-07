#!/bin/bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# Runs INSIDE the builder container: the bng_pppoe IPv6 Clocks/Packet
# scenarios (ADR 0042 amendment), with one dual-stack PPPoE session
# programmed by CLI on pg0 (client 02:00:00:00:00:02, id 1, the SLAAC
# /64 2001:db8:1::/64, the delegated prefix 2001:db8:100::/56, the IA_NA
# 2001:db8:1::10) and pg1 as the core side. Scenarios:
#
#   forward6     an IPv6 session frame from the client's SLAAC /64 into
#                pg0: the PPPoE header checks, the session lookup, the
#                source scope and anti-spoof checks and the decap into
#                ip6-input on the way to ip6-lookup
#   forward6-pd  the same from an address inside the delegated prefix
#   spoofed6     the same from a source outside every prefix: the
#                anti-spoof drop (ip6 spoofed)
#   encap6       IPv6 to the client's /128 into pg1: ip6-lookup resolves
#                the route to the DPO, bng-pppoe-encap6 frames it toward
#                pg0 with the PPP protocol 0x0057
#
# Then the shows: an oversized packet drawing Packet Too Big against the
# peer's MRU (never a fragment, rfc8200 5), a link-local source to a
# global destination dropped (ip6 off link), a DHCPv6 datagram to UDP
# 547 punted as PPPOE_SESSION (bng_punt present). Release build only;
# the rig measures and shows and asserts nothing (the osvbng lab's Robot
# suites are the proofs).

set -euo pipefail

B=/work/vpp/build-root/build-vpp-native/vpp
export LD_LIBRARY_PATH=$B/lib/x86_64-linux-gnu
mkdir -p /run/vpp

MEASURE_SECONDS=${MEASURE_SECONDS:-5}

cat > /tmp/perf-startup.conf <<CONF
unix { nodaemon log /tmp/vpp.log cli-listen /run/vpp/cli.sock gid 0 }
socksvr { socket-name /run/vpp/api.sock }
cpu { main-core 0 }
memory { main-heap-size 512M }
buffers { buffers-per-numa 65536 }
plugins {
  path $B/lib/x86_64-linux-gnu/vpp_plugins
  plugin dpdk_plugin.so { disable }
  plugin bng_punt_plugin.so { enable }
  plugin bng_pppoe_plugin.so { enable }
}
CONF

$B/bin/vpp -c /tmp/perf-startup.conf &
until $B/bin/vppctl -s /run/vpp/cli.sock show version >/dev/null 2>&1; do sleep 1; done
cli() { $B/bin/vppctl -s /run/vpp/cli.sock "$@"; }

cli create packet-generator interface pg0
cli create packet-generator interface pg1
cli set interface state pg0 up
cli set interface state pg1 up
cli set interface ip address pg1 2001:db8::1/64
cli set interface ip address pg0 2001:db8:1::1/64
cli set interface mtu packet 1500 pg0
MAC0=$(cli show hardware-interfaces pg0 | grep -oE "([0-9a-f]{2}:){5}[0-9a-f]{2}" | head -1)
MAC1=$(cli show hardware-interfaces pg1 | grep -oE "([0-9a-f]{2}:){5}[0-9a-f]{2}" | head -1)
MAC0HEX=${MAC0//:/}

# The core host the client's packets are forwarded to, so the forward
# scenarios measure a transit path and not ip6-local's answer.
cli set ip neighbor pg1 2001:db8::2 02:00:00:00:00:03 static
cli bng_pppoe session id 1 client-mac 02:00:00:00:00:02 local-mac $MAC0 interface pg0 client-ip 10.1.1.10 slaac-prefix 2001:db8:1::/64 delegated-prefix 2001:db8:100::/56 client-ip6 2001:db8:1::10 link-local fe80::2 mtu 1492 mss 1452 1432
cli show bng_pppoe sessions
cli show ip6 fib 2001:db8:1::/64
cli show ip6 fib 2001:db8:100::/56
cli show ip6 fib 2001:db8:1::10/128

# The frames: a PPPoE session (0x8864, VER/TYPE 0x11, CODE 0, session
# 1) carrying PPP protocol 0x0057 then an IPv6 UDP packet. The IPv6
# packet is 40 + UDP 8 + 238 payload = 286 (payload_length 246 = 0xf6),
# so the PPPoE LENGTH is 2 + 286 = 288 = 0x0120. Sources: one in the
# SLAAC /64, one in the delegated prefix, one outside both, a
# link-local, each to the global core; and a DHCPv6 datagram from the
# link-local to ff02::1:2 on UDP 546 -> 547.
L2=${MAC0HEX}020000000002886411000001
IP6HDR=6000000000f61140
UDP=$(printf '%04x%04x%04x0000' 1000 2000 246)
UDP547=$(printf '%04x%04x%04x0000' 546 547 246)
PAYLOAD=$(printf '00%.0s' $(seq 1 238))
SRC_SLAAC=20010db800010000123456789abcdef0 # inside 2001:db8:1::/64
SRC_PD=20010db8010000010000000000000001     # inside 2001:db8:100::/56
SRC_SPOOF=20010db8dead00000000000000000001  # outside every prefix
SRC_LL=fe800000000000000000000000000002
DST_CORE=20010db8000000000000000000000002
DST_DHCP=ff020000000000000000000000010002   # ff02::1:2

# After the PPPoE LENGTH (0120) comes the PPP protocol 0x0057, then the
# IPv6 packet (rfc2516 section 4, rfc5072 sec 2).
FWD=${L2}01200057${IP6HDR}${SRC_SLAAC}${DST_CORE}${UDP}${PAYLOAD}
FWDPD=${L2}01200057${IP6HDR}${SRC_PD}${DST_CORE}${UDP}${PAYLOAD}
SPOOF=${L2}01200057${IP6HDR}${SRC_SPOOF}${DST_CORE}${UDP}${PAYLOAD}
LLOFF=${L2}01200057${IP6HDR}${SRC_LL}${DST_CORE}${UDP}${PAYLOAD}
DHCP6=${L2}01200057${IP6HDR}${SRC_LL}${DST_DHCP}${UDP547}${PAYLOAD}

raw_stream() { # name source hex [rate]
  local rate=""
  [ -n "${4:-}" ] && rate="rate $4"
  cli packet-generator new "name $1 limit 0 $rate node ethernet-input source $2 size $((${#3} / 2))-$((${#3} / 2)) data { hex 0x$3 }"
}

sample() { # nodes...
  cli clear runtime
  cli clear errors
  sleep "$MEASURE_SECONDS"
  printf '%-20s %14s %14s %12s\n' node clocks/pkt vectors/call pkts
  for node in "$@"; do
    cli show runtime | awk -v n="$node" \
      '$1==n {printf "%-20s %14s %14s %12s\n", $1, $6, $7, $4}'
  done
  cli show errors | grep -E "bng-pppoe|bng-punt" | sed 's/^/    /' || true
}

measure() { # label stream-fn paced-rate nodes...
  local label=$1 fn=$2 paced=$3; shift 3
  echo "--- $label, paced ${paced}pps"
  $fn "$label-paced" "$paced"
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

forward_stream() { raw_stream "$1" pg0 "$FWD" "$2"; }
forwardpd_stream() { raw_stream "$1" pg0 "$FWDPD" "$2"; }
spoof_stream() { raw_stream "$1" pg0 "$SPOOF" "$2"; }
encap_stream() {
  local rate=""
  [ -n "${2:-}" ] && rate="rate $2"
  cli packet-generator new "name $1 limit 0 $rate node ethernet-input source pg1 size 300-300 data { IP6: 02:00:00:00:00:03 -> $MAC1 UDP: 2001:db8::2 -> 2001:db8:1::10 UDP: 2000 -> 1000 incrementing 200 }"
}
big_stream() { # name
  cli packet-generator new "name $1 limit 100 rate 50 node ethernet-input source pg1 size 1800-1800 data { IP6: 02:00:00:00:00:03 -> $MAC1 UDP: 2001:db8::2 -> 2001:db8:1::10 UDP: 2000 -> 1000 incrementing 1700 }"
}

echo "===== bng_pppoe IPv6 Clocks/Packet"
measure forward6 forward_stream 50000 bng-pppoe-input ethernet-input bng-punt-pppoe-sess ip6-input ip6-lookup pg1-output
measure forward6-pd forwardpd_stream 50000 bng-pppoe-input
measure spoofed6 spoof_stream 50000 bng-pppoe-input
measure encap6 encap_stream 50000 bng-pppoe-encap6 ip6-lookup ip6-input pg0-output
cli show memory main-heap | head -3

echo "===== shows"
echo "--- a link-local source to a global destination is dropped"
cli clear errors
raw_stream lloff pg0 "$LLOFF" 10
cli packet-generator enable
sleep 2
cli packet-generator disable
cli packet-generator delete lloff
cli show errors | grep -E "bng-pppoe" | sed 's/^/    /' || true
echo "--- a DHCPv6 datagram to UDP 547 is punted as PPPOE_SESSION"
cli clear errors
raw_stream dhcp6 pg0 "$DHCP6" 10
cli packet-generator enable
sleep 2
cli packet-generator disable
cli packet-generator delete dhcp6
cli show errors | grep -E "bng-pppoe|bng-punt" | sed 's/^/    /' || true
echo "--- 1800 byte packets to the client draw Packet Too Big, never a fragment"
cli clear errors
big_stream big
cli packet-generator enable
sleep 3
cli packet-generator disable
cli packet-generator delete big
cli show errors | grep -E "bng-pppoe|icmp6|frag" | sed 's/^/    /' || true
cli show bng_pppoe sessions
cli bng_pppoe session del id 1 client-mac 02:00:00:00:00:02
cli show bng_pppoe sessions
cli show ip6 fib 2001:db8:1::10/128
