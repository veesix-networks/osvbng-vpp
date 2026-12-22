#!/bin/bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# Runs INSIDE the builder container: the bng_pppoe Clocks/Packet
# scenarios and its functional checks, with one session programmed by
# CLI on pg0 (client 02:00:00:00:00:02, id 1, 10.1.1.10) and pg1 as
# the core side. Scenarios:
#
#   decap        PPPoE/IPv4 session frames into pg0: the lookup, the
#                source check and the decapsulation into ip4-input
#   spoofed      the same frames from another source address: the
#                anti-spoof drop
#   encap        IPv4 to the client into pg1: ip4-lookup resolves the
#                host route to the DPO, bng-pppoe-encap4 rebuilds the
#                frame toward pg0
#
# Then the echo rule end to end: a received Echo-Request answered, the
# generator sending on its interval, the miss count reaching the limit
# with the event counted (no listener here), and a backup interface
# answering nothing. Release build only; a debug number is worse than
# none.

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
cli set interface ip address pg1 10.0.0.1/24
cli set interface ip address pg0 10.1.1.1/24
MAC0=$(cli show hardware-interfaces pg0 | grep -oE "([0-9a-f]{2}:){5}[0-9a-f]{2}" | head -1)
MAC1=$(cli show hardware-interfaces pg1 | grep -oE "([0-9a-f]{2}:){5}[0-9a-f]{2}" | head -1)
MAC0HEX=${MAC0//:/}

cli bng_pppoe session id 1 client-mac 02:00:00:00:00:02 local-mac $MAC0 interface pg0 client-ip 10.1.1.10 mss 1452 1432 echo 2 misses 3 tx-magic 0x1234 rx-magic 0x5678 group g1
# A subscriber behind two exact tags, and one on a sub-interface that
# matches any inner tag, whose frames' C-VLAN is compared with the
# session's (osvbng ADR 0129).
cli create sub-interfaces pg0 201 dot1q 201 inner-dot1q 10 exact-match
cli create sub-interfaces pg0 200 dot1q 200 inner-dot1q any
cli set interface state pg0.201 up
cli set interface state pg0.200 up
cli set interface ip address pg0.201 10.3.1.1/24
cli set interface ip address pg0.200 10.2.1.1/24
cli bng_pppoe session id 3 client-mac 02:00:00:00:00:02 local-mac $MAC0 interface pg0.201 outer-vlan 201 inner-vlan 10 client-ip 10.3.1.10 mss 1452 1432
cli bng_pppoe session id 2 client-mac 02:00:00:00:00:02 local-mac $MAC0 interface pg0.200 outer-vlan 200 inner-vlan 10 client-ip 10.2.1.10 mss 1452 1432
cli show bng_pppoe sessions

# The frames: PPPoE session (0x8864) carrying IPv4 from the client, the
# same from a wrong source, an LCP Echo-Request with the peer's magic,
# and a TCP SYN (10.1.1.10:40000 to 10.0.0.1:80) with an MSS option of
# 65535, the clamp's rare path (ADR 0043). 300 bytes for the data
# frames, the pg size below.
DATA=${MAC0HEX}020000000002886411000001011800214500011600004000401124cc0a01010a0a00000103e807d00102000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
SPOOF=${MAC0HEX}020000000002886411000001011800214500011600004000401124cc0a01010b0a00000103e807d00102000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
PAYLOAD=$(printf '00%.0s' $(seq 1 252))
tagged() { # svid cvid session-id checksum source
  echo "${MAC0HEX}0200000000028100$1""8100$2""88641100$3""01180021450001160000400040""11$4$5""0a00000103e807d00102$PAYLOAD"
}
QINQ=$(tagged 00c9 000a 0003 24ca 0a03010a)
LINE=$(tagged 00c8 000a 0002 24cb 0a02010a)
WRONGLINE=$(tagged 00c8 000b 0002 24cb 0a02010a)
ECHO=${MAC0HEX}020000000002886411000001000ac0210901000800005678
SYN=${MAC0HEX}020000000002886411000001002e00214500002c00004000400625c10a01010a0a0000019c40005000000001000000006002ffffec3d00000204ffff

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

decap_stream() { raw_stream "$1" pg0 "$DATA" "$2"; }
spoof_stream() { raw_stream "$1" pg0 "$SPOOF" "$2"; }
qinq_stream() { raw_stream "$1" pg0 "$QINQ" "$2"; }
line_stream() { raw_stream "$1" pg0 "$LINE" "$2"; }
wrongline_stream() { raw_stream "$1" pg0 "$WRONGLINE" "$2"; }
syn_stream() { raw_stream "$1" pg0 "$SYN" "$2"; }
encap_stream() {
  local rate=""
  [ -n "${2:-}" ] && rate="rate $2"
  cli packet-generator new "name $1 limit 0 $rate node ethernet-input source pg1 size 300-300 data { IP4: 02:00:00:00:00:03 -> $MAC1 UDP: 10.0.0.2 -> 10.1.1.10 UDP: 2000 -> 1000 incrementing 200 }"
}

echo "===== bng_pppoe Clocks/Packet"
measure decap decap_stream 50000 bng-pppoe-input ethernet-input bng-punt-pppoe-sess ip4-input
measure spoofed spoof_stream 50000 bng-pppoe-input
# Every frame a SYN: the option walk and the checksum update on each,
# the worst case of the clamp; "TCP SYN MSS clamped" counts them.
measure syn syn_stream 50000 bng-pppoe-input
measure qinq qinq_stream 50000 bng-pppoe-input ethernet-input
measure line line_stream 50000 bng-pppoe-input ethernet-input
measure wrong-line wrongline_stream 50000 bng-pppoe-input
measure encap encap_stream 50000 bng-pppoe-encap4 ip4-lookup ip4-input pg0-output
cli show memory main-heap | head -3

# The rig measures and shows; it asserts nothing. The encapsulated
# bytes, the echo rule and the backup gate are proven by the osvbng lab's
# Robot suites (tests/07 to tests/10 there), where a real client drives
# the plugin.
echo "===== echo rule"
cli clear errors
raw_stream echo pg0 "$ECHO" 1
cli packet-generator enable
sleep 7
cli packet-generator disable
cli packet-generator delete echo
cli show errors | grep -E "bng-pppoe" | sed 's/^/    /' || true
cli show bng_pppoe sessions
echo "--- silence: the miss count climbs to the limit and the event is counted"
sleep 9
cli show bng_pppoe sessions
echo "--- backup: nothing answered, the state held at zero"
cli bng_pppoe group g1 backup
cli clear errors
raw_stream echo2 pg0 "$ECHO" 1
cli packet-generator enable
sleep 5
cli packet-generator disable
cli show errors | grep -E "bng-pppoe" | sed 's/^/    /' || true
cli show bng_pppoe sessions
cli show bng_pppoe groups
cli bng_pppoe group g1 active
cli bng_pppoe session del id 1 client-mac 02:00:00:00:00:02
cli show bng_pppoe sessions
cli show ip fib 10.1.1.10/32
