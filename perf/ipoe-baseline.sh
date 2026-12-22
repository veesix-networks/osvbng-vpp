#!/bin/bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# Runs INSIDE the builder container: the bng_ipoe Clocks/Packet
# scenarios, with one session programmed by CLI on pg0 (client
# 02:00:00:00:00:02 at 10.1.1.10) and pg1 as the core side. Scenarios:
#
#   forward      IPv4 from the client into pg0: the lookup, the MAC
#                check and the per-session count on the way to
#                ip4-lookup
#   spoofed      the same frames from a source with no session: the
#                anti-spoof drop
#   wrong-mac    the session's source address from another MAC: the
#                anti-spoof drop on the binding
#   qinq         forward on a sub-interface with two exact tags
#   line         forward on one that matches any inner tag, the frame's
#                C-VLAN compared with the session's (osvbng ADR 0129)
#   wrong-line   the session's source and MAC on another C-VLAN: dropped
#   encap        IPv4 to the client into pg1: ip4-lookup resolves the
#                host route to the DPO, bng-ipoe-encap4 builds the
#                frame toward pg0
#
# Then the shows: an oversized packet with DF drawing the ICMP, one
# without DF fragmented and re-encapsulated, a DHCP frame from 0.0.0.0
# passing the filter. Release build only; a debug number is worse than
# none. The rig measures and shows; it asserts nothing (the osvbng lab's
# Robot suites are the proofs).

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
  plugin bng_ipoe_plugin.so { enable }
}
CONF

$B/bin/vpp -c /tmp/perf-startup.conf &
until $B/bin/vppctl -s /run/vpp/cli.sock show version >/dev/null 2>&1; do sleep 1; done
cli() { $B/bin/vppctl -s /run/vpp/cli.sock "$@"; }

cli create packet-generator interface pg0
cli create packet-generator interface pg1
cli set interface state pg0 up
cli set interface state pg1 up
cli set interface ip address pg1 10.0.0.1/24
cli set interface ip address pg0 10.1.1.1/24
cli set interface mtu packet 1500 pg0
MAC0=$(cli show hardware-interfaces pg0 | grep -oE "([0-9a-f]{2}:){5}[0-9a-f]{2}" | head -1)
MAC1=$(cli show hardware-interfaces pg1 | grep -oE "([0-9a-f]{2}:){5}[0-9a-f]{2}" | head -1)
MAC0HEX=${MAC0//:/}

# The core host the client's packets are forwarded to, so the forward
# scenario measures a transit path and not ip4-local's answer.
cli set ip neighbor pg1 10.0.0.2 02:00:00:00:00:03 static
cli bng_ipoe interface pg0 enable
cli bng_ipoe session interface pg0 client-ip 10.1.1.10 client-mac 02:00:00:00:00:02 local-mac $MAC0 mss 1460 1440
# An exact pair of tags and any inner tag, a subscriber on each.
cli create sub-interfaces pg0 201 dot1q 201 inner-dot1q 10 exact-match
cli create sub-interfaces pg0 200 dot1q 200 inner-dot1q any
for sub in "200 10.2.1" "201 10.3.1"; do
  set -- $sub
  cli set interface state pg0.$1 up
  cli set interface ip address pg0.$1 $2.1/24
  cli bng_ipoe interface pg0.$1 enable
  cli bng_ipoe session interface pg0.$1 client-ip $2.10 client-mac 02:00:00:00:00:02 local-mac $MAC0 outer-vlan $1 inner-vlan 10 mss 1460 1440
done
cli show bng_ipoe sessions
cli show bng_ipoe interfaces

# The frames: IPv4 from the client to the core host, the same from a
# source with no session, the session's source from another MAC, and a
# DHCP DISCOVER shape from 0.0.0.0. 300 bytes for the data frames, the
# pg size below. The IPv4 header checksums are fixed for these exact
# headers (ip4-input drops a wrong one before any feature runs).
CSUM_DATA=4cb
CSUM_SPOOF=4ca
PAYLOAD=$(printf '00%.0s' $(seq 1 254))
DATA=${MAC0HEX}0200000000020800450001160000400040112${CSUM_DATA}0a01010a0a00000203e807d00102$PAYLOAD
SPOOF=${MAC0HEX}0200000000020800450001160000400040112${CSUM_SPOOF}0a01010b0a00000203e807d00102$PAYLOAD
WRONGMAC=${MAC0HEX}0200000000090800450001160000400040112${CSUM_DATA}0a01010a0a00000203e807d00102$PAYLOAD
# The first frame from 10.2.1.10 and 10.3.1.10, tagged.
tagged() { # svid cvid checksum source
  echo "${MAC0HEX}0200000000028100$1""8100$2""080045000116000040004011$3$4""0a00000203e807d00102$PAYLOAD"
}
LINE=$(tagged 00c8 000a 24ca 0a02010a)
WRONGLINE=$(tagged 00c8 000b 24ca 0a02010a)
QINQ=$(tagged 00c9 000a 24c9 0a03010a)
DHCP=ffffffffffff02000000000208004500011600004000401139d800000000ffffffff004400430102$PAYLOAD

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
  cli show errors | grep -E "bng-ipoe" | sed 's/^/    /' || true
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

forward_stream() { raw_stream "$1" pg0 "$DATA" "$2"; }
spoof_stream() { raw_stream "$1" pg0 "$SPOOF" "$2"; }
wrongmac_stream() { raw_stream "$1" pg0 "$WRONGMAC" "$2"; }
qinq_stream() { raw_stream "$1" pg0 "$QINQ" "$2"; }
line_stream() { raw_stream "$1" pg0 "$LINE" "$2"; }
wrongline_stream() { raw_stream "$1" pg0 "$WRONGLINE" "$2"; }
encap_stream() {
  local rate=""
  [ -n "${2:-}" ] && rate="rate $2"
  cli packet-generator new "name $1 limit 0 $rate node ethernet-input source pg1 size 300-300 data { IP4: 02:00:00:00:00:03 -> $MAC1 UDP: 10.0.0.2 -> 10.1.1.10 UDP: 2000 -> 1000 incrementing 200 }"
}
big_stream() { # name [df]
  cli packet-generator new "name $1 limit 100 rate 50 node ethernet-input source pg1 size 1800-1800 data { IP4: 02:00:00:00:00:03 -> $MAC1 UDP: 10.0.0.2 -> 10.1.1.10 ${2:-} UDP: 2000 -> 1000 incrementing 1700 }"
}

echo "===== bng_ipoe Clocks/Packet"
measure forward forward_stream 50000 bng-ipoe-input ethernet-input ip4-input ip4-lookup ip4-rewrite pg1-output
measure spoofed spoof_stream 50000 bng-ipoe-input
measure wrong-mac wrongmac_stream 50000 bng-ipoe-input
measure qinq qinq_stream 50000 bng-ipoe-input ethernet-input
measure line line_stream 50000 bng-ipoe-input ethernet-input
measure wrong-line wrongline_stream 50000 bng-ipoe-input
measure encap encap_stream 50000 bng-ipoe-encap4 ip4-lookup ip4-input pg0-output
cli show memory main-heap | head -3

echo "===== shows"
echo "--- 0.0.0.0 passes the filter"
cli clear errors
raw_stream dhcp pg0 "$DHCP" 10
cli packet-generator enable
sleep 2
cli packet-generator disable
cli packet-generator delete dhcp
cli show errors | grep -E "bng-ipoe" | sed 's/^/    /' || true
echo "--- 1800 byte packets without DF are fragmented at the circuit's MTU and encapsulated"
cli clear errors
big_stream big
cli packet-generator enable
sleep 3
cli packet-generator disable
cli packet-generator delete big
cli show errors | grep -E "bng-ipoe|ip4-frag" | sed 's/^/    /' || true
echo "--- the same with DF draws ICMP fragmentation needed"
cli clear errors
big_stream bigdf df
cli packet-generator enable
sleep 3
cli packet-generator disable
cli packet-generator delete bigdf
cli show errors | grep -E "bng-ipoe|icmp" | sed 's/^/    /' || true
cli show bng_ipoe sessions
cli show ip fib 10.1.1.10/32
cli bng_ipoe session del interface pg0 client-ip 10.1.1.10
cli bng_ipoe interface pg0 disable
cli show bng_ipoe sessions
cli show bng_ipoe interfaces
