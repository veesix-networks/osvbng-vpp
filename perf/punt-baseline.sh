#!/bin/bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# Runs INSIDE the builder container: the bng_punt Clocks/Packet
# scenarios. Each scenario offers a continuous pg stream, clears the
# runtime counters, waits a measurement window, and reads back per-node
# clocks. Three scenarios cover the three costs a punt node has:
#
#   not-enabled   the per-packet gate when punt is off for the RX
#                 interface (port registered by another interface)
#   policed       the token bucket refusing a storm
#   punting       the real path: policer pass, shm copy, ring publish,
#                 with the actual osvbng-up driver draining the rings
#
# Release build only; a debug number is worse than none.

set -euo pipefail

B=/work/vpp/build-root/build-vpp-native/vpp
export LD_LIBRARY_PATH=$B/lib/x86_64-linux-gnu
mkdir -p /run/vpp

MEASURE_SECONDS=${MEASURE_SECONDS:-5}
NODES="bng-punt-dhcp ethernet-input ip4-input ip4-udp-lookup"

cat > /tmp/perf-startup.conf <<EOF
unix { nodaemon log /tmp/vpp.log cli-listen /run/vpp/cli.sock gid 0 }
socksvr { socket-name /run/vpp/api.sock }
cpu { main-core 0 }
memory { main-heap-size 512M }
buffers { buffers-per-numa 65536 }
plugins {
  path $B/lib/x86_64-linux-gnu/vpp_plugins
  plugin dpdk_plugin.so { disable }
  plugin bng_punt_plugin.so { enable }
}
EOF

$B/bin/vpp -c /tmp/perf-startup.conf &
until $B/bin/vppctl -s /run/vpp/cli.sock show version >/dev/null 2>&1; do sleep 1; done
cli() { $B/bin/vppctl -s /run/vpp/cli.sock "$@"; }

cli create packet-generator interface pg0
cli create packet-generator interface pg1
cli set interface state pg0 up
cli set interface state pg1 up
cli set interface ip address pg0 10.0.0.1/24
MAC=$(cli show hardware-interfaces pg0 | grep -oE "([0-9a-f]{2}:){5}[0-9a-f]{2}" | head -1)

stream() { # name [rate]; no rate = flat out, which is what fills
  # 256-packet vectors and makes prefetch and coalescing real.
  local rate=""
  [ -n "${2:-}" ] && rate="rate $2"
  cli packet-generator new "name $1 limit 0 $rate node ethernet-input source pg0 size 300-300 data { IP4: 02:00:00:00:00:02 -> $MAC UDP: 10.0.0.2 -> 10.0.0.1 UDP: 68 -> 67 incrementing 200 }"
}

sample() {
  cli clear runtime
  cli clear errors
  sleep "$MEASURE_SECONDS"
  printf '%-18s %14s %14s %12s\n' node clocks/pkt vectors/call pkts
  for node in $NODES; do
    cli show runtime | awk -v n="$node" \
      '$1==n {printf "%-18s %14s %14s %12s\n", $1, $6, $7, $4}'
  done
  cli show errors | grep -E "bng-punt" | sed 's/^/    /' || true
}

# measure runs one scenario under both load profiles. Paced load keeps
# vectors near 1 (an idle dataplane taking occasional control frames);
# saturated load fills vectors toward 256, which is where the batching
# techniques the review bar mandates either show up or do not. The
# regression signal for import PRs is the SATURATED number.
measure() { # label stream-name paced-rate
  echo "--- $1, paced ${3}pps"
  stream "$2-paced" "$3"
  cli packet-generator enable
  sample
  cli packet-generator disable
  cli packet-generator delete "$2-paced"

  echo "--- $1, saturated (pg flat out)"
  stream "$2-flat"
  cli packet-generator enable
  sample
  cli packet-generator disable
  cli packet-generator delete "$2-flat"
}

echo "== bng_punt Clocks/Packet baseline"
echo "== $(cli show version | head -1)"
echo "== window ${MEASURE_SECONDS}s per scenario, containerized main thread:"
echo "== compare runs on the same box only."

# Scenario 1: enabled elsewhere, not on the RX interface. The UDP port
# registration is global, so pg0 frames reach the node and take the
# not-enabled drop.
cli bng_punt enable pg1 protocol dhcpv4
measure "not-enabled gate" notenabled 5e4

# Scenario 2: enabled on the RX interface, default policer (1000 pps):
# under saturation the policed path is the hot one.
cli bng_punt enable pg0 protocol dhcpv4
measure "policed storm, policer 1000pps" policed 5e4

# Scenario 3: the real punt path with the real consumer: policer
# unlimited, driver attached and draining. Paced stays under the drain
# capacity (pure punt cost); saturated exceeds it, so its number blends
# punt and ring-full shed, which is the true overload behavior. The
# punted/dropped counters printed after say which was which.
/perf/.osvbng-up -cp 127.0.0.1:19500 -cp-cpri 127.0.0.1:19501 \
  -dataplane vpp -dataplane-config "api=/run/vpp/api.sock,ports=1:access0" \
  > /tmp/up.log 2>&1 &
UP=$!
for i in $(seq 1 10); do grep -q "vpp punt attached" /tmp/up.log && break; sleep 1; done
cli bng_punt policer protocol dhcpv4 rate 0
measure "punting, unlimited policer, driver draining" punting 5e4
cli show bng_punt stats | sed -n '1,3p' | sed 's/^/    /'
kill $UP 2>/dev/null || true

# Memory: the punt path allocates nothing per packet, so these should
# be flat run over run; a growing heap between two runs of this rig is
# itself a finding.
echo "--- memory"
cli show memory main-heap | head -3 | sed 's/^/    /'
cli show buffers | sed 's/^/    /'

echo "== done"
