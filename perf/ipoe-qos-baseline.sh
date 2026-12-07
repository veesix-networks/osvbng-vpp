#!/bin/bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# Runs INSIDE the builder container: the bng_qos Clocks/Packet
# scenarios of osvbng ADR 0060 point 10 and context/design/qos.md ("The
# measurement"), one IPoE session on pg0 (client 02:00:00:00:00:02 at
# 10.1.1.10) with pg1 as the core side, ipoe-baseline.sh's shape.
# Scenarios, each paced and saturated:
#
#   forward         bng-ipoe-input without a policer: this run's baseline
#   forward-policed the same session with a two-rate policer upstream
#                   at a rate above the offered load: the policer's own
#                   cost on the owner (everything conforms)
#   forward-dropped the same with a policer far below the load: the
#                   violate path, every packet dropped and counted
#   encap           bng-ipoe-encap4 without a policer
#   encap-policed   the downstream policer on the owner
#   encap-dropped   the downstream violate path
#   encap-shaped    the downstream scheduler (ADR 0060 point 4) at a
#                   rate and burst above the load, DIFFSERV4, the
#                   stream DF: the enqueue's cost in bng-ipoe-encap4
#                   and bng-qos-dequeue's per dequeued packet
#   encap-shaped-dropped
#                   the scheduler at 64 kbit/s with a one-frame limit:
#                   the limit drop in the encap node, the trickle in
#                   the dequeue
#   encap-shaped-codel
#                   the scheduler at 100 Mbit/s with a 1 MB limit under
#                   a saturating load: the queue stands at the limit,
#                   the sojourn far above TARGET, and CoDel's drop state
#                   shows in the class counters beside the overflow
#   encap-shaped-idle
#                   the scheduler owned and nothing offered:
#                   bng-qos-dequeue's clocks per call with an empty
#                   ring (the column reads per call when no vector
#                   went through)
#
# With WORKERS=N (N at least 2) VPP runs N workers and the saturated
# streams are placed on every worker in turn; the session's owner is
# the first candidate worker (bng_qos_owner: pg registers no RX queue,
# so the owner set is every worker on the node and session 0 takes the
# first), so (N-1)/N of the packets take the handoff. Then two more
# scenarios read the per-thread runtimes:
#
#   forward-handoff the policed upstream from every worker: the sender
#                   side's enqueue is in bng-ipoe-input on the other
#                   workers, the owner's second pass in its own
#   encap-handoff   the same downstream
#   encap-shaped-handoff
#                   the shaped downstream from every worker: the
#                   handoff as above with the enqueue and the dequeue
#                   on the owner, the class limit at 1 MB so the
#                   owner's queue cannot swallow the rig's buffer pool
#
# The port tree (ADR 0060 point 5) on a session re-made on the
# sub-interface pg0.100, so its circuit carries the outer tag a group
# names:
#
#   encap-shaped-sub
#                   the flat shaped session on the sub-interface: the
#                   baseline of the tree rows (the rewrite is four
#                   bytes longer than pg0's)
#   encap-tree      a tree on pg0 (port 400 Gbit/s, one group for
#                   S-VID 100 at the same, weight 1), nothing waiting:
#                   bng-ipoe-encap4 over encap-shaped-sub (the
#                   activation cascade) and bng-qos-dequeue per
#                   dequeued packet through three tiers
#   encap-tree-shared
#                   eight sessions under the group, each with its own
#                   stream, the group not binding: the DRR among them
#   encap-tree-bound
#                   the group at 100 Mbit/s with the 1 MB class limit
#                   under a saturating load: the group binds, the
#                   port's and the group's counters show what left
#   encap-tree-handoff
#                   WORKERS=N: every worker sends, the tree's owner
#                   (the first worker on the port's node) dequeues
#   encap-tree-cross
#                   WORKER_CORES and CROSS_WORKERS set on a two-node
#                   host: the senders on the other socket only, the
#                   owner on the port's: the cross-socket handoff per
#                   handed-off packet and the owner's dequeue with
#                   every buffer from the other node
#
# Release build only; a debug number is worse than none. The rig
# measures and shows; it asserts nothing (the osvbng lab's Robot suites
# are the proofs). Same box, relative: the hardware hosts' numbers are
# the ones the design doc records.

set -euo pipefail

B=/work/vpp/build-root/build-vpp-native/vpp
export LD_LIBRARY_PATH=$B/lib/x86_64-linux-gnu
mkdir -p /run/vpp

MEASURE_SECONDS=${MEASURE_SECONDS:-5}
WORKERS=${WORKERS:-0}
CPU="cpu { main-core 0 }"
[ "$WORKERS" -gt 0 ] && CPU="cpu { main-core 0 workers $WORKERS }"
# WORKER_CORES places the workers on named cores instead (the
# cross-socket scenario on a two-node host: "1-3,9-11" puts workers 0
# to 2 on node 0 and 3 to 5 on node 1); WORKERS must be their count.
[ -n "${WORKER_CORES:-}" ] && CPU="cpu { main-core 0 corelist-workers $WORKER_CORES }"
# CROSS_WORKERS names the pg workers (0-based) of the other socket for
# the encap-tree-cross scenario; empty skips it.
CROSS_WORKERS=${CROSS_WORKERS:-}

cat > /tmp/perf-startup.conf <<CONF
unix { nodaemon log /tmp/vpp.log cli-listen /run/vpp/cli.sock gid 0 }
socksvr { socket-name /run/vpp/api.sock }
$CPU
memory { main-heap-size 512M }
buffers { buffers-per-numa 65536 }
plugins {
  path $B/lib/x86_64-linux-gnu/vpp_plugins
  plugin dpdk_plugin.so { disable }
  plugin policer_plugin.so { enable }
  plugin bng_qos_plugin.so { enable }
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

cli set ip neighbor pg1 10.0.0.2 02:00:00:00:00:03 static
cli bng_ipoe interface pg0 enable

# The session is re-added with each shape (the add is the upsert): no
# policer, a policer above any load this rig offers (400 Gbit/s cir,
# 800 Gbit/s pir, 64 MB bursts: a saturated pg on one thread offers
# tens of Mpps of 300 byte frames, near 100 Gbit/s, which a 40 Gbit/s
# policer rightly colored half yellow), a policer below it (64 kbit/s).
session() { # [up-policer ...] [down-policer ...]
  cli bng_ipoe session interface pg0 client-ip 10.1.1.10 client-mac 02:00:00:00:00:02 local-mac $MAC0 mss 1460 1440 "$@"
}
WIDE="400000000 800000000 64000000 64000000"
NARROW="64 128 2000 2000"
# The scheduler's shapes: a rate above the load with a burst and a
# limit of 64 MB (nothing queues for long, nothing overflows), and a 64
# kbit/s rate with a burst of two frames and a limit of one 324 byte
# frame (every packet past the first is a limit drop).
WIDE_S="400000000 64000000 64000000"
NARROW_S="64 1000 400"
CODEL_S="100000 64000 1000000"
# The handoff's shape: the wide rate with a 1 MB class limit, because
# the owner cannot drain N-1 saturated senders and a limit above the
# rig's buffer pool (65536 buffers) lets its queue swallow the pool and
# starve the senders' generators; the limit drops instead, as a
# deployment's limit would.
HANDOFF_S="400000000 64000000 1000000"

CSUM_DATA=4cb
PAYLOAD=$(printf '00%.0s' $(seq 1 254))
DATA=${MAC0HEX}0200000000020800450001160000400040112${CSUM_DATA}0a01010a0a00000203e807d00102$PAYLOAD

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
  printf '%-20s %14s %14s %12s\n' node clocks/pkt vectors/call pkts
  for node in "$@"; do
    cli show runtime | awk -v n="$node" \
      '/^Thread [0-9]+/ {t=$2} $1==n {printf "%-20s %14s %14s %12s  thread %s\n", $1, $6, $7, $4, t}'
  done
  cli show errors | grep -E "bng-ipoe|bng-qos" | sed 's/^/    /' || true
  cli show bng_qos policers | grep -E "conform|exceed|violate" | sed 's/^/    /' || true
  cli show bng_qos schedulers | grep -E "enqueued|thread" | sed 's/^/    /' || true
}

# FAST_PPS is a third load for the tree rows: paced below the owner's
# capacity but at full vectors, so the dequeue's per-packet cost is
# read with the queue never standing (saturated, the tree's dequeue is
# the thread's bottleneck and the standing queue's cold buffers are
# what the number shows, as the scheduling section's codel row).
FAST_PPS=${FAST_PPS:-6000000}
measure() { # label stream-fn paced-rate nodes... (FAST=1 adds the fast load)
  local label=$1 fn=$2 paced=$3; shift 3
  echo "--- $label, paced ${paced}pps"
  $fn "$label-paced" "$paced"
  cli packet-generator enable
  sample "$@"
  cli packet-generator disable
  cli packet-generator delete "$label-paced"
  if [ "${FAST:-0}" = 1 ]; then
    echo "--- $label, paced ${FAST_PPS}pps"
    $fn "$label-fast" "$FAST_PPS"
    cli packet-generator enable
    sample "$@"
    cli packet-generator disable
    cli packet-generator delete "$label-fast"
  fi
  echo "--- $label, saturated"
  $fn "$label-sat" ""
  cli packet-generator enable
  sample "$@"
  cli packet-generator disable
  cli packet-generator delete "$label-sat"
}

forward_stream() { raw_stream "$1" pg0 "$DATA" "$2"; }
encap_stream() {
  local rate=""
  [ -n "${2:-}" ] && rate="rate $2"
  cli packet-generator new "name $1 limit 0 $rate node ethernet-input source pg1 size 300-300 data { IP4: 02:00:00:00:00:03 -> $MAC1 UDP: 10.0.0.2 -> 10.1.1.10 UDP: 2000 -> 1000 incrementing 200 }"
}

FWD_NODES="bng-ipoe-input ethernet-input ip4-input ip4-lookup ip4-rewrite pg1-output"
ENC_NODES="bng-ipoe-encap4 ip4-lookup ip4-input pg0-output"
SCHED_NODES="bng-ipoe-encap4 bng-qos-dequeue ip4-lookup ip4-input pg0-output"

echo "===== bng_qos Clocks/Packet (workers $WORKERS)"
session
cli show bng_ipoe sessions
measure forward forward_stream 50000 $FWD_NODES
measure encap encap_stream 50000 $ENC_NODES
session up-policer $WIDE down-policer $WIDE
cli show bng_ipoe sessions
measure forward-policed forward_stream 50000 $FWD_NODES
measure encap-policed encap_stream 50000 $ENC_NODES
session up-policer $NARROW down-policer $NARROW
measure forward-dropped forward_stream 50000 $FWD_NODES
measure encap-dropped encap_stream 50000 $ENC_NODES
# The scheduler alone (a profile names a downstream policer or a
# scheduler, never both: ADR 0060 point 4).
session down-scheduler $WIDE_S
cli show bng_ipoe sessions
measure encap-shaped encap_stream 50000 $SCHED_NODES
session down-scheduler $NARROW_S
measure encap-shaped-dropped encap_stream 50000 $SCHED_NODES
session down-scheduler $CODEL_S
measure encap-shaped-codel encap_stream 50000 $SCHED_NODES
echo "--- encap-shaped-idle: the owner's dequeue with nothing queued"
session down-scheduler $WIDE_S
sample bng-qos-dequeue
cli show runtime | awk '/^Thread [0-9]+/ {t=$2} $1=="bng-qos-dequeue" {printf "    calls %s clocks %s  thread %s\n", $3, $6, t}'
cli show memory main-heap | head -3

if [ "$WORKERS" -ge 2 ]; then
  # Two loads: every sender saturated, where the owner cannot drain
  # N-1 senders' worth on top of its own and the frame queue's
  # congestion drops show (the sender's number then prices a refused
  # enqueue as much as an accepted one), and every sender paced at
  # HANDOFF_PPS, where the queue keeps up and the two numbers are the
  # enqueue on the sender and the second pass on the owner.
  HANDOFF_PPS=${HANDOFF_PPS:-2000000}
  echo "===== handoff: every worker sends, the owner polices"
  session up-policer $WIDE down-policer $WIDE
  cli show bng_ipoe sessions | grep owner
  for load in saturated paced; do
    rate=""
    [ "$load" = paced ] && rate="$HANDOFF_PPS"
    echo "--- forward-handoff, $load on $WORKERS workers"
    for w in $(seq 0 $((WORKERS - 1))); do raw_stream "fwd-w$w" pg0 "$DATA" "$rate" "$w"; done
    cli packet-generator enable
    sample bng-ipoe-input ip4-lookup
    cli packet-generator disable
    for w in $(seq 0 $((WORKERS - 1))); do cli packet-generator delete "fwd-w$w"; done
    echo "--- encap-handoff, $load on $WORKERS workers"
    for w in $(seq 0 $((WORKERS - 1))); do
      cli packet-generator new "name enc-w$w limit 0 ${rate:+rate $rate} worker $w node ethernet-input source pg1 size 300-300 data { IP4: 02:00:00:00:00:03 -> $MAC1 UDP: 10.0.0.2 -> 10.1.1.10 UDP: 2000 -> 1000 incrementing 200 }"
    done
    cli packet-generator enable
    sample bng-ipoe-encap4 ip4-lookup
    cli packet-generator disable
    for w in $(seq 0 $((WORKERS - 1))); do cli packet-generator delete "enc-w$w"; done
  done
  echo "===== handoff: every worker sends, the owner shapes"
  session down-scheduler $HANDOFF_S
  for load in saturated paced; do
    rate=""
    [ "$load" = paced ] && rate="$HANDOFF_PPS"
    echo "--- encap-shaped-handoff, $load on $WORKERS workers"
    for w in $(seq 0 $((WORKERS - 1))); do
      cli packet-generator new "name shp-w$w limit 0 ${rate:+rate $rate} worker $w node ethernet-input source pg1 size 300-300 data { IP4: 02:00:00:00:00:03 -> $MAC1 UDP: 10.0.0.2 -> 10.1.1.10 UDP: 2000 -> 1000 incrementing 200 }"
    done
    cli packet-generator enable
    sample bng-ipoe-encap4 bng-qos-dequeue ip4-lookup
    cli packet-generator disable
    for w in $(seq 0 $((WORKERS - 1))); do cli packet-generator delete "shp-w$w"; done
  done
fi

echo "===== the port tree: the session on pg0.100"
cli bng_ipoe session del interface pg0 client-ip 10.1.1.10
cli create sub-interfaces pg0 100
cli set interface state pg0.100 up
cli bng_ipoe interface pg0.100 enable
# The eight sessions of the shared scenario: 10.1.1.10 to .17, the
# first being the one every single-session row uses.
subsession() { # n [down-scheduler ...]
  local n=$1; shift
  cli bng_ipoe session interface pg0.100 client-ip 10.1.1.$((10 + n)) \
    client-mac 02:00:00:00:00:$(printf %02x $((0x10 + n))) local-mac $MAC0 \
    outer-vlan 100 mss 1460 1440 "$@"
}
sub_stream() { # name dst-n [rate] [worker]
  local rate="" worker=""
  [ -n "${3:-}" ] && rate="rate $3"
  [ -n "${4:-}" ] && worker="worker $4"
  cli packet-generator new "name $1 limit 0 $rate $worker node ethernet-input source pg1 size 300-300 data { IP4: 02:00:00:00:00:03 -> $MAC1 UDP: 10.0.0.2 -> 10.1.1.$((10 + $2)) UDP: 2000 -> 1000 incrementing 200 }"
}
# The single-session rows and the shared scenario keep every stream
# on worker 0 when there are workers: the tree's owner is the first
# worker on the port's node, so nothing is handed off until the
# handoff rows ask for it.
W0=${WORKERS:+0}
[ "$WORKERS" -eq 0 ] && W0=""
sub_encap_stream() { sub_stream "$1" 0 "${2:-}" "$W0"; }
TREE_NODES="bng-ipoe-encap4 bng-qos-dequeue ip4-lookup ip4-input pg0-output"
tree_sample() {
  sample "$@"
  cli show bng_qos ports | grep -E "rate|group" | sed 's/^/    /' || true
}
subsession 0 down-scheduler $WIDE_S
cli show bng_ipoe sessions | grep -E "owner|scheduler"
FAST=1 measure encap-shaped-sub sub_encap_stream 50000 $SCHED_NODES
# The tree: the port and the group both far above the load, one group
# for the circuit's outer tag.
WIDE_T="rate 400000000 burst 64000000"
cli bng_qos port pg0 $WIDE_T group 100 weight 1 $WIDE_T
cli show bng_qos ports
cli show bng_qos schedulers | grep -E "owner|tree"
FAST=1 measure encap-tree sub_encap_stream 50000 $TREE_NODES
cli show bng_qos ports
# The tree's dequeue at full vectors with the standing queue in cache:
# the session's limit at 64 kB, so the saturated load overflows in the
# encap node and the owner dequeues warm buffers (saturated, with a
# deep limit, the tree's dequeue is the thread's bottleneck, the queue
# stands and the buffers are cold, as the scheduling section's codel
# row).
echo "--- encap-tree-warm: the session's limit at 64 kB, saturated"
subsession 0 down-scheduler 400000000 64000000 64000
sub_stream warm-sat 0 "" "$W0"
cli packet-generator enable
tree_sample $TREE_NODES
cli packet-generator disable
cli packet-generator delete warm-sat
# The shared scenario's sessions: 2.4 Gbit/s each (a quantum of 300 kB,
# a turn of a thousand frames, so the cursor moves every few frames),
# a 64 kB limit so the eight standing queues stay in the owner's L2
# (a deep queue of cold buffers is what the scheduling section's codel
# row shows, not the tiers).
SHARED_S="2400000 64000000 64000"
echo "--- encap-tree-shared: eight sessions under the group, saturated"
for n in $(seq 0 7); do subsession $n down-scheduler $SHARED_S; done
for n in $(seq 0 7); do sub_stream "shr-$n" $n "" "$W0"; done
cli packet-generator enable
tree_sample $TREE_NODES
cli packet-generator disable
for n in $(seq 0 7); do cli packet-generator delete "shr-$n"; done
for n in $(seq 1 7); do cli bng_ipoe session del interface pg0.100 client-ip 10.1.1.$((10 + n)); done
echo "--- encap-tree-bound: the group at 100 Mbit/s binds, saturated"
subsession 0 down-scheduler $HANDOFF_S
cli bng_qos port pg0 $WIDE_T group 100 weight 1 rate 100000 burst 64000
cli clear runtime
sub_stream bound-sat 0 "" "$W0"
cli packet-generator enable
tree_sample $TREE_NODES
cli packet-generator disable
cli packet-generator delete bound-sat
cli bng_qos port pg0 $WIDE_T group 100 weight 1 $WIDE_T

# The three-tier shares (osvbng tests/32's plan, v0 51's): the port at
# 8 Mbit/s over the groups 100 (6 Mbit/s, weight 2), 200 and 300 (3
# Mbit/s, weight 1) with the sessions 2 and 8 Mbit/s under 100 and two
# of 4 Mbit/s under each of 200 and 300, every stream saturating; the
# schedulers' dequeued bytes over the window are the shares (50/25/25
# between the groups, 10/40/12.5/12.5/12.5/12.5 between the sessions).
# The rig shows, the lab asserts.
echo "===== tree shares: the v0 51 plan on the rig"
cli bng_ipoe session del interface pg0.100 client-ip 10.1.1.10
for v in 200 300; do
  cli create sub-interfaces pg0 $v
  cli set interface state pg0.$v up
  cli bng_ipoe interface pg0.$v enable
done
share_session() { # n vlan rate-kbps
  cli bng_ipoe session interface pg0.$2 client-ip 10.1.1.$((20 + $1)) \
    client-mac 02:00:00:00:00:$(printf %02x $((0x20 + $1))) local-mac $MAC0 \
    outer-vlan $2 mss 1460 1440 down-scheduler $3 16000 64000
}
share_session 0 100 2000
share_session 1 100 8000
share_session 2 200 4000
share_session 3 200 4000
share_session 4 300 4000
share_session 5 300 4000
cli bng_qos port pg0 rate 8000 burst 16000 \
  group 100 weight 2 rate 6000 burst 16000 \
  group 200 weight 1 rate 3000 burst 16000 \
  group 300 weight 1 rate 3000 burst 16000
for n in $(seq 0 5); do sub_stream "shares-$n" $((n + 10)) "" "$W0"; done
cli packet-generator enable
sleep 2
before=$(cli show bng_qos schedulers | grep -E "^\[|best-effort" | paste - - | awk '{for (i = 1; i <= NF; i++) if ($i ~ /^dequeued$/) print $(i + 1)}' | cut -d/ -f2 | tr '\n' ' ')
sleep "$MEASURE_SECONDS"
after=$(cli show bng_qos schedulers | grep -E "^\[|best-effort" | paste - - | awk '{for (i = 1; i <= NF; i++) if ($i ~ /^dequeued$/) print $(i + 1)}' | cut -d/ -f2 | tr '\n' ' ')
cli packet-generator disable
echo "--- shares over $MEASURE_SECONDS s: the sessions' dequeued IP bytes before and after"
echo "    before: $before"
echo "    after:  $after"
cli show bng_qos ports
for n in $(seq 0 5); do cli packet-generator delete "shares-$n"; done
for n in $(seq 0 5); do cli bng_ipoe session del interface pg0.$([ $n -lt 2 ] && echo 100 || ([ $n -lt 4 ] && echo 200 || echo 300)) client-ip 10.1.1.$((20 + n)); done
cli bng_qos port pg0 del
for v in 200 300; do cli bng_ipoe interface pg0.$v disable; done
subsession 0 down-scheduler $HANDOFF_S
cli bng_qos port pg0 $WIDE_T group 100 weight 1 $WIDE_T

if [ "$WORKERS" -ge 2 ]; then
  echo "===== tree handoff: every worker sends, the tree's owner dequeues"
  subsession 0 down-scheduler $HANDOFF_S
  cli show bng_qos ports | grep owner
  for load in saturated paced; do
    rate=""
    [ "$load" = paced ] && rate="${HANDOFF_PPS:-2000000}"
    echo "--- encap-tree-handoff, $load on $WORKERS workers"
    for w in $(seq 0 $((WORKERS - 1))); do sub_stream "trh-w$w" 0 "$rate" "$w"; done
    cli packet-generator enable
    tree_sample bng-ipoe-encap4 bng-qos-dequeue ip4-lookup
    cli packet-generator disable
    for w in $(seq 0 $((WORKERS - 1))); do cli packet-generator delete "trh-w$w"; done
  done
  if [ -n "$CROSS_WORKERS" ]; then
    echo "===== tree cross-socket: the senders on workers $CROSS_WORKERS, the owner on the port's node"
    for load in saturated paced; do
      rate=""
      [ "$load" = paced ] && rate="${HANDOFF_PPS:-2000000}"
      echo "--- encap-tree-cross, $load"
      for w in $CROSS_WORKERS; do sub_stream "trx-w$w" 0 "$rate" "$w"; done
      cli packet-generator enable
      tree_sample bng-ipoe-encap4 bng-qos-dequeue ip4-lookup
      cli packet-generator disable
      for w in $CROSS_WORKERS; do cli packet-generator delete "trx-w$w"; done
    done
  fi
fi

echo "===== shows"
cli show bng_ipoe sessions
cli show bng_qos policers
cli show bng_qos schedulers
cli show bng_qos ports
cli bng_qos port pg0 del
cli show bng_qos schedulers | grep -E "owner|tree"
cli bng_ipoe session del interface pg0.100 client-ip 10.1.1.10
cli show bng_qos policers
cli show bng_qos schedulers
cli bng_ipoe interface pg0.100 disable
cli bng_ipoe interface pg0 disable
