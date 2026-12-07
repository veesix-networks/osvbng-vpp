#!/bin/bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# Runs INSIDE the builder container: the cgnat rows of a user plane
# without the session plugins (osvbng ADR 0062 point 13; vbng #458;
# context/design/cgnat.md, the fourth section's measurement). The
# startup.conf loads policer, bng_qos and cgnat and neither bng_ipoe
# nor bng_pppoe, so cgnat-in2out's feature constraint on
# bng-ipoe-input resolves to a missing node (a warning in the log, not
# a failure) and the node runs on a routed interface: pg0 carries
# 10.1.1.1/24 with the subscriber 10.1.1.10 a static neighbor, pg1 is
# the core side as cgnat-baseline.sh has it. Scenarios, each paced and
# saturated:
#
#   standalone-forward   the routed interface with no pool and the
#                        feature off: this run's baseline
#   standalone-in2out    one flow translated on the owner: the node
#                        with no session plugin ahead of it
#   standalone-out2in    the reverse flow
#   standalone-first-packet
#                        SESSIONS_FIRST packets each a flow's first on
#                        the routed interface: the create row
#
# Then a second VPP life without bng_qos (NO_QOS=1 is implied; the
# script restarts VPP itself): the plugin loads, says so in its log
# line, refuses a pool by name, and the forward row is unchanged with
# cgnat loaded and idle.

set -euo pipefail

B=/work/vpp/build-root/${VPP_BUILD_DIR:-build-vpp-native}/vpp
export LD_LIBRARY_PATH=$B/lib/x86_64-linux-gnu
mkdir -p /run/vpp

MEASURE_SECONDS=${MEASURE_SECONDS:-5}
WORKERS=${WORKERS:-0}
SESSIONS_FIRST=${SESSIONS_FIRST:-1000000}
MAIN_HEAP=${MAIN_HEAP:-8G}

trap 'echo "===== vpp log tail"; tail -40 /tmp/vpp.log 2>/dev/null || true' EXIT
CPU="cpu { main-core 0 }"
[ "$WORKERS" -gt 0 ] && CPU="cpu { main-core 0 workers $WORKERS }"
[ -n "${WORKER_CORES:-}" ] && CPU="cpu { main-core 0 corelist-workers $WORKER_CORES }"

# start_vpp <qos: yes|no>: one VPP life with the plugin set of a
# standalone user plane, bng_qos present or not.
start_vpp() {
  local qos="plugin bng_qos_plugin.so { enable }"
  [ "$1" = no ] && qos="plugin bng_qos_plugin.so { disable }"
  cat > /tmp/perf-startup.conf <<CONF
unix { nodaemon log /tmp/vpp.log cli-listen /run/vpp/cli.sock gid 0 }
socksvr { socket-name /run/vpp/api.sock }
$CPU
memory { main-heap-size $MAIN_HEAP }
buffers { buffers-per-numa 65536 }
plugins {
  path $B/lib/x86_64-linux-gnu/vpp_plugins
  plugin default { disable }
  plugin policer_plugin.so { enable }
  $qos
  plugin cgnat_plugin.so { enable }
}
cgnat { max-mappings 65536 }
CONF
  $B/bin/vpp -c /tmp/perf-startup.conf &
  VPP_PID=$!
  until $B/bin/vppctl -s /run/vpp/cli.sock show version >/dev/null 2>&1; do sleep 1; done
}
stop_vpp() {
  kill "$VPP_PID" 2>/dev/null || true
  wait "$VPP_PID" 2>/dev/null || true
  rm -f /run/vpp/cli.sock /run/vpp/api.sock
}
cli() { $B/bin/vppctl -s /run/vpp/cli.sock "$@"; }

start_vpp yes
echo "===== the plugin's ready line (bng_qos loaded, no session plugin)"
# vlib_log lines are in `show logging`; the feature arc's warning about
# the missing bng-ipoe-input is logged there too.
cli show logging | grep -iE "cgnat|bng-ipoe-input|feature" || true
cli show plugins | grep -E "cgnat|bng_" || true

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

# The subscriber behind the routed interface and the core's next hop,
# both static so no ARP is in any row.
cli set ip neighbor pg0 10.1.1.10 02:00:00:00:00:02 static
cli set ip neighbor pg1 10.0.0.2 02:00:00:00:00:03 static
cli ip route add 10.0.0.0/8 via 10.0.0.2 pg1

CAPACITY=$((2 * SESSIONS_FIRST + 100000))
[ "$WORKERS" -gt 1 ] && CAPACITY=$((CAPACITY * WORKERS))
pool() {
  cli cgnat pool id 1 outside-table 0 inside-table 0 outside 100.64.0.0/24 block-size 512 max-blocks 2 max-sessions-per-subscriber 16000000 max-sessions $CAPACITY "$@"
}
# The mapping's port is the routed interface: the driver hands the
# first routed interface of the inside instance for the owner's NUMA
# set (design/cgnat.md, the fourth section's "The static mappings").
mapping() {
  cli cgnat mapping pool 1 table 0 inside 10.1.1.10 port pg0 block 100.64.0.10 1024-1535 "$@"
}

PAYLOAD=$(printf '00%.0s' $(seq 1 254))
DATA=${MAC0HEX}0200000000020800450001160000400040112${CSUM_DATA:-4cb}0a01010a0a00000203e807d00102$PAYLOAD

raw_stream() { # name source hex [rate] [worker]
  local rate="" worker=""
  [ -n "${4:-}" ] && rate="rate $4"
  [ -n "${5:-}" ] && worker="worker $5"
  cli packet-generator new "name $1 limit 0 $rate $worker node ethernet-input source $2 size $((${#3} / 2))-$((${#3} / 2)) data { hex 0x$3 }"
}

sample() { # nodes...
  cli clear runtime
  cli clear errors
  sleep "$MEASURE_SECONDS"
  printf '%-22s %14s %14s %12s\n' node clocks/pkt vectors/call pkts
  for node in "$@"; do
    cli show runtime | awk -v n="$node" \
      '/^Thread [0-9]+/ {t=$2} $1==n {printf "%-22s %14s %14s %12s  thread %s\n", $1, $6, $7, $4, t}'
  done
  cli show errors | grep -E "cgnat" | sed 's/^/    /' || true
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

measure_once() { # label stream-fn nodes...
  local label=$1 fn=$2; shift 2
  echo "--- $label, saturated, once"
  $fn "$label-once"
  cli clear runtime
  cli clear errors
  cli packet-generator enable
  sleep "$MEASURE_SECONDS"
  printf '%-22s %14s %14s %12s\n' node clocks/pkt vectors/call pkts
  for node in "$@"; do
    cli show runtime | awk -v n="$node" \
      '/^Thread [0-9]+/ {t=$2} $1==n {printf "%-22s %14s %14s %12s  thread %s\n", $1, $6, $7, $4, t}'
  done
  cli show errors | grep -E "cgnat" | sed 's/^/    /' || true
  cli packet-generator disable
  cli packet-generator delete "$label-once"
}

forward_stream() { raw_stream "$1" pg0 "$DATA" "$2"; }
PAYLOAD_TERM="incrementing 8"
in2out_flows() { # name n [rate] [worker]
  local rate="" worker=""
  [ -n "${3:-}" ] && rate="rate $3"
  [ -n "${4:-}" ] && worker="worker $4"
  local ports=2000
  [ "$2" -gt 1 ] && ports="2000-$((2000 + $2 - 1))"
  cli packet-generator new "name $1 limit 0 $rate $worker node ethernet-input source pg0 size 300-300 data { IP4: 02:00:00:00:00:02 -> $MAC0 UDP: 10.1.1.10 -> 10.0.0.2 UDP: 1000 -> $ports $PAYLOAD_TERM }"
}
out2in_flows() { # name outside-port [rate] [worker]
  local rate="" worker=""
  [ -n "${3:-}" ] && rate="rate $3"
  [ -n "${4:-}" ] && worker="worker $4"
  cli packet-generator new "name $1 limit 0 $rate $worker node ethernet-input source pg1 size 300-300 data { IP4: 02:00:00:00:00:03 -> $MAC1 UDP: 10.0.0.2 -> 100.64.0.10 UDP: 2000 -> $2 $PAYLOAD_TERM }"
}
OWNER_W=""
owner_worker() {
  [ "$WORKERS" -gt 0 ] || return 0
  local t
  t=$(cli show cgnat mappings | grep -oE "owner thread [0-9]+" | head -1 | awk '{print $3}')
  OWNER_W=$((t - 1))
  echo "the mapping's owner is thread $t (pg worker $OWNER_W)"
}
one_in2out() { in2out_flows "$1" 1 "$2" "$OWNER_W"; }
one_out2in() { out2in_flows "$1" "$OUTSIDE_PORT" "$2" "$OWNER_W"; }

# On a routed interface the arc is ip4-input, the feature, ip4-lookup,
# ip4-rewrite; no bng-ipoe-input and no encap on the way back.
FWD_NODES="ip4-input cgnat-in2out ip4-lookup ip4-rewrite pg1-output"
O2I_NODES="cgnat-out2in ip4-lookup ip4-rewrite pg0-output"

echo "===== cgnat standalone Clocks/Packet (workers $WORKERS, first $SESSIONS_FIRST)"
measure standalone-forward forward_stream 50000 $FWD_NODES

pool
mapping
cli cgnat interface pg0 enable drop-unmapped
sleep 1
cli show cgnat pools
cli show cgnat mappings
owner_worker
measure standalone-in2out one_in2out 50000 $FWD_NODES
OUTSIDE_PORT=$(cli show cgnat sessions | grep -oE "as 100\.64\.0\.10:[0-9]+" | head -1 | cut -d: -f2 || true)
OUTSIDE_PORT=${OUTSIDE_PORT:-1024}
echo "the flow 10.1.1.10:1000 was given outside port $OUTSIDE_PORT"
measure standalone-out2in one_out2in 50000 $O2I_NODES

# The create row on the routed interface, cold tables, the UDP timeout
# at one second so the lazy expiry frees as it goes (cgnat-baseline.sh,
# first-packet).
cli cgnat pool id 1 del
pool udp-timeout 1
mapping block 100.64.0.10 1536-2047
sleep 1
owner_worker
first_stream() { # name
  cli packet-generator new "name $1 limit $SESSIONS_FIRST ${OWNER_W:+worker $OWNER_W} node ethernet-input source pg0 size 300-300 data { IP4: 02:00:00:00:00:02 -> $MAC0 UDP: 10.1.1.10 -> 10.0.0.2 UDP: 1000-2023 -> 2000-65535 $PAYLOAD_TERM }"
}
measure_once standalone-first-packet first_stream $FWD_NODES
cli show cgnat pools | grep -E "sessions|drops"

echo "===== memory"
cli show memory main-heap | head -3

echo "===== a second life without bng_qos: the plugin loads and refuses"
stop_vpp
start_vpp no
cli show logging | grep -iE "cgnat" || true
cli show plugins | grep -E "cgnat|bng_qos" || true
cli create packet-generator interface pg0
cli create packet-generator interface pg1
cli set interface state pg0 up
cli set interface state pg1 up
cli set interface ip address pg1 10.0.0.1/24
cli set interface ip address pg0 10.1.1.1/24
MAC0=$(cli show hardware-interfaces pg0 | grep -oE "([0-9a-f]{2}:){5}[0-9a-f]{2}" | head -1)
MAC0HEX=${MAC0//:/}
DATA=${MAC0HEX}0200000000020800450001160000400040112${CSUM_DATA:-4cb}0a01010a0a00000203e807d00102$PAYLOAD
cli set ip neighbor pg0 10.1.1.10 02:00:00:00:00:02 static
cli set ip neighbor pg1 10.0.0.2 02:00:00:00:00:03 static
cli ip route add 10.0.0.0/8 via 10.0.0.2 pg1
echo "--- a pool without bng_qos (expected: refused, feature disabled)"
pool 2>&1 || true
cli show cgnat pools
measure no-qos-forward forward_stream 50000 ip4-input ip4-lookup ip4-rewrite pg1-output
stop_vpp
echo "===== done"
