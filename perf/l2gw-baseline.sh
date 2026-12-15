#!/bin/bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# Runs INSIDE the builder container: the bng_l2gw Clocks/Packet
# scenarios, with lines programmed by CLI between pg0 (the access) and
# pg1 (the handoff). Scenarios:
#
#   up           QinQ frames of a line into pg0 (S 100, C 10): the exact
#                lookup and the rewrite in place to the handoff's 200.1
#   down         the same line's frames into pg1 (200.1): the way back
#   transparent  frames of a static map's S-VLAN 10 into pg0: the
#                wildcard lookup, the outer kept, no rewrite
#   backup       the line's frames with its group backup: the gate's drop
#   held         an armed tuple with no line, packet mode: one punt
#                (dropped here, no bng_punt), then the hold's drop
#   other        untagged frames on pg0 with the feature on: what the
#                node costs a frame no line or arming claims
#   up-bond      the up scenario with the access a bond of pg2 and pg3
#                (XOR, so no partner is needed): the frames enter pg2,
#                bond-input gives them the bond's index and the node
#                finds the bond's line (osvbng ADR 0111 point 9)
#   down-bond    that line's frames into pg1 (201.1): the way back, out
#                of the bond, with the bond's transmit node beside it
#
# Release build only; a debug number is worse than none.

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
  plugin bng_l2gw_plugin.so { enable }
}
CONF

$B/bin/vpp -c /tmp/perf-startup.conf &
until $B/bin/vppctl -s /run/vpp/cli.sock show version >/dev/null 2>&1; do sleep 1; done
cli() { $B/bin/vppctl -s /run/vpp/cli.sock "$@"; }

cli create packet-generator interface pg0
cli create packet-generator interface pg1
cli set interface state pg0 up
cli set interface state pg1 up

cli bng_l2gw group g1 active
cli bng_l2gw line pg0 outer 100 inner 10 handoff pg1 handoff-outer 200 handoff-inner 1 group g1
cli bng_l2gw line pg0 outer 10 transparent handoff pg1 group g1
cli bng_l2gw arm pg0 outer 300 last 399 two-tags packet
cli show bng_l2gw

# 300-byte frames: QinQ 0x8100/0x8100 IPv4 UDP, from the subscriber
# 02:00:00:00:00:02 to the retail BNG 02:00:00:00:00:09.
PAYLOAD=$(printf '00%.0s' $(seq 1 254))
q() { # outer inner
  printf '020000000009020000000002%04x%04x%04x%04x0800%s' 0x8100 "$1" 0x8100 "$2" "$PAYLOAD"
}
UP=$(q 100 10)
DOWN=$(printf '020000000002020000000009%04x%04x%04x%04x0800%s' 0x8100 200 0x8100 1 "$PAYLOAD")
TRANSPARENT=$(q 10 77)
HELD=$(q 300 5)
OTHER=$(printf '0200000000090200000000020800%s0000000000000000' "$PAYLOAD")

raw_stream() { # name source hex [rate]
  local rate=""
  [ -n "${4:-}" ] && rate="rate $4"
  # pg starts the source's device-input arc before the node named, so
  # bng-l2gw-input runs as it does behind a NIC driver.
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
  cli show errors | grep -E "bng-l2gw" | sed 's/^/    /' || true
}

measure() { # label source hex paced-rate nodes...
  local label=$1 src=$2 hex=$3 paced=$4; shift 4
  echo "--- $label, paced ${paced}pps"
  raw_stream "$label-paced" "$src" "$hex" "$paced"
  cli packet-generator enable
  sample "$@"
  cli packet-generator disable
  cli packet-generator delete "$label-paced"
  echo "--- $label, saturated"
  raw_stream "$label-sat" "$src" "$hex" ""
  cli packet-generator enable
  sample "$@"
  cli packet-generator disable
  cli packet-generator delete "$label-sat"
}

echo "===== bng_l2gw Clocks/Packet"
measure up pg0 "$UP" 50000 bng-l2gw-input
measure down pg1 "$DOWN" 50000 bng-l2gw-input
measure transparent pg0 "$TRANSPARENT" 50000 bng-l2gw-input
measure held pg0 "$HELD" 50000 bng-l2gw-input
measure other pg0 "$OTHER" 50000 bng-l2gw-input ethernet-input
cli create packet-generator interface pg2
cli create packet-generator interface pg3
cli create bond mode xor load-balance l2
cli bond add BondEthernet0 pg2
cli bond add BondEthernet0 pg3
cli set interface state pg2 up
cli set interface state pg3 up
cli set interface state BondEthernet0 up
cli bng_l2gw line BondEthernet0 outer 100 inner 10 handoff pg1 handoff-outer 201 handoff-inner 1 group g1
cli show bond details
measure up-bond pg2 "$UP" 50000 bond-input bng-l2gw-input
DOWN_BOND=$(printf '020000000002020000000009%04x%04x%04x%04x0800%s' 0x8100 201 0x8100 1 "$PAYLOAD")
measure down-bond pg1 "$DOWN_BOND" 50000 bng-l2gw-input BondEthernet0-tx
cli bng_l2gw group g1 backup
measure backup pg0 "$UP" 50000 bng-l2gw-input

echo "===== functional"
cli bng_l2gw group g1 active
cli clear errors
raw_stream check pg0 "$UP" ""
cli packet-generator enable
sleep 1
cli packet-generator disable
cli show bng_l2gw
cli show errors | grep -E "bng-l2gw" || true
