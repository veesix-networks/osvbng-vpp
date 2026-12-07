#!/bin/bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# Runs INSIDE the builder container: the cgnat Clocks/Packet scenarios
# of osvbng ADR 0062 point 6 and context/design/cgnat.md ("The
# measurement"), ipoe-baseline.sh's shape: one IPoE session on pg0
# (client 02:00:00:00:00:02 at 10.1.1.10, table 0) with pg1 as the
# core side (10.0.0.0/24 and 10.0.0.0/8 behind 10.0.0.2), a pool whose
# outside prefix 100.64.0.0/24 the mapping draws block 0 of
# 100.64.0.10 from. Scenarios, each paced and saturated:
#
#   forward        bng-ipoe-input and the arc without a pool: this
#                  run's baseline
#   forward-natless the pool present, the session's table in no pool:
#                  the bitmap test every NAT-less subscriber pays
#   in2out         the session translated, one flow: the owner table,
#                  the session table and the rewrite on the owner
#   out2in         the reverse, one flow: the block owner table, the
#                  session table and the rewrite
#   in2out-1k, out2in-1k, in2out-many
#                  the same at a thousand and at SESSIONS_MANY flows
#                  (the remote port and address cycled by pg, one
#                  outside port shared under EIM), the tables'
#                  footprint at scale
#   first-packet   SESSIONS_FIRST packets each a flow's first (pg
#                  cycling the inside port over two blocks and the
#                  remote port over its range, once): the create row,
#                  with the port take on the first block's worth and
#                  the lazy expiry's one look inside every create
#   pool-flap      the pool deleted and re-added under in2out: the
#                  one-shot barrier, read from the barrier count and
#                  the drops in the gap
#   churn          COUNT mappings added and deleted ROUNDS times during
#                  in2out: the interrupt delivery priced, the barrier
#                  count unchanged
#
# With WORKERS=N (N at least 2) the saturated streams are placed on
# every worker in turn and the mapping's owner is bng_qos's pick, so
# (N-1)/N of the packets take the handoff:
#
#   in2out-handoff, out2in-handoff
#                  per thread: the sender's enqueue and the owner's
#                  second pass in the owner node; HANDOFF_SENDERS
#                  names the pg workers that send (default every
#                  worker), so the cross-socket case (ADR 0062 point
#                  6's scenario 3) runs the row twice on hw-mlx5 with
#                  WORKER_CORES on both sockets: once with the near
#                  senders, once with the far. A worker that receives
#                  handoffs and sends nothing is kept polling by a
#                  one-packet-a-second stream (keep_awake below): an
#                  idle pg worker sleeps in epoll and the wake is
#                  charged to the owner node
#
# The vbng #456 rows (context/design/cgnat.md, the second section's
# measurement), each after the one-flow rows with the mapping and its
# session in place:
#
#   icmp-echo      an Echo Request from the session through in2out,
#                  the identifier mapped: against the in2out row
#   icmp-error-out2in
#                  a Destination Unreachable from pg1 quoting the
#                  session's translated flow: the validation, the
#                  block owner from the inner source port, the reverse
#                  EIM, the inner header reverted
#   icmp-error-in2out
#                  the same from the subscriber about an inbound flow
#   hairpin        a second session and mapping on the same owner; a
#                  flow from the first to the second's outside
#                  endpoint: in2out, the named next, out2in-owner, the
#                  encap
#   fragments      two-fragment datagrams through in2out: the
#                  reassembly visit per fragment
#   portless       GRE from the session: the drop and one ICMP 3,2 a
#                  second
#   ttl-pass       the session's flow with TTL 1: passed untranslated
#
# The vbng #457 rows (the third section's measurement):
#
#   bypass, bypass-32
#                  a flow to a destination in the pool's no-translate
#                  set, four entries then thirty-two with the match
#                  last: the miss path and the compare per packet
#   in2out-range, out2in-range, first-packet-range
#                  the one-flow rows and the create with the mapping's
#                  block a range of sixteen block sizes
#   in2out-vrf, out2in-vrf
#                  the one-flow rows with the session and the mapping
#                  in table 100
#
#   beside        (scenario 6) the session saturating its owner while
#                  a thousand other mappings send one packet a second
#                  each from another worker: the thousand's loss from
#                  their counters and their in-dataplane time from the
#                  trace on the sending worker, split by whether their
#                  owner is the saturated one
#
# Release build only; same box, relative: the hardware hosts' numbers
# are the ones the design doc records.

set -euo pipefail

# VPP_BUILD_DIR=build-vpp_debug-native runs the scenario on the debug
# tree's ASSERTs (VPP_DEV_BUILD=debug make vpp-dev): numbers from it
# mean nothing, the crash it catches does.
B=/work/vpp/build-root/${VPP_BUILD_DIR:-build-vpp-native}/vpp
export LD_LIBRARY_PATH=$B/lib/x86_64-linux-gnu
mkdir -p /run/vpp

MEASURE_SECONDS=${MEASURE_SECONDS:-5}
WORKERS=${WORKERS:-0}
SESSIONS_MANY=${SESSIONS_MANY:-1000000}
SESSIONS_FIRST=${SESSIONS_FIRST:-1000000}
# A million sessions per worker populates about 2 GB and the create
# rows 3.2 GB (plugins/cgnat/docs/PERF.md); the handoff rows after them
# allocate the frame queues' frames on the same heap, which 4 GB left
# no room for on hw-x520 (os_panic in the first handoff row).
MAIN_HEAP=${MAIN_HEAP:-8G}
HANDOFF_PPS=${HANDOFF_PPS:-2000000}

# VPP's own log is the rig's only record of a panic: the container goes
# with the run, so its tail is printed on any exit.
trap 'echo "===== vpp log tail"; tail -40 /tmp/vpp.log 2>/dev/null || true' EXIT
CPU="cpu { main-core 0 }"
[ "$WORKERS" -gt 0 ] && CPU="cpu { main-core 0 workers $WORKERS }"
[ -n "${WORKER_CORES:-}" ] && CPU="cpu { main-core 0 corelist-workers $WORKER_CORES }"

cat > /tmp/perf-startup.conf <<CONF
unix { nodaemon log /tmp/vpp.log cli-listen /run/vpp/cli.sock gid 0 }
socksvr { socket-name /run/vpp/api.sock }
$CPU
memory { main-heap-size $MAIN_HEAP }
buffers { buffers-per-numa 65536 }
plugins {
  path $B/lib/x86_64-linux-gnu/vpp_plugins
  plugin dpdk_plugin.so { disable }
  plugin policer_plugin.so { enable }
  plugin bng_qos_plugin.so { enable }
  plugin bng_ipoe_plugin.so { enable }
  plugin cgnat_plugin.so { enable }
}
cgnat { max-mappings 65536 }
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
# A second table for the NAT-less row: the session's table in no pool.
cli ip table add 7
MAC0=$(cli show hardware-interfaces pg0 | grep -oE "([0-9a-f]{2}:){5}[0-9a-f]{2}" | head -1)
MAC1=$(cli show hardware-interfaces pg1 | grep -oE "([0-9a-f]{2}:){5}[0-9a-f]{2}" | head -1)
MAC0HEX=${MAC0//:/}

cli set ip neighbor pg1 10.0.0.2 02:00:00:00:00:03 static
cli ip route add 10.0.0.0/8 via 10.0.0.2 pg1
cli bng_ipoe interface pg0 enable
# The driver enables the translation feature on every access circuit
# while a pool is programmed; the rig does it once here.
cli cgnat interface pg0 enable

session() { # [table n]
  cli bng_ipoe session interface pg0 client-ip 10.1.1.10 client-mac 02:00:00:00:00:02 local-mac $MAC0 mss 1460 1440 "$@"
}
# The pool: 100.64.0.0/24 outside in table 0, blocks of 512 from 1024,
# a generous session limit so the many-flow rows are not the limit's.
# The capacity is divided across the workers and every flow here lands
# on the owner, so it is sized per worker (the first hardware run had
# 725000 of a million first packets refused at a quarter share).
CAPACITY=$(( (SESSIONS_MANY > SESSIONS_FIRST ? SESSIONS_MANY : 2 * SESSIONS_FIRST) + 100000 ))
[ "$WORKERS" -gt 1 ] && CAPACITY=$((CAPACITY * WORKERS))
pool() {
  cli cgnat pool id 1 outside-table 0 inside-table 0 outside 100.64.0.0/24 block-size 512 max-blocks 2 max-sessions-per-subscriber 16000000 max-sessions $CAPACITY "$@"
}
mapping() {
  cli cgnat mapping pool 1 table 0 inside 10.1.1.10 port pg0 block 100.64.0.10 1024-1535 "$@"
}

CSUM_DATA=4cb
PAYLOAD=$(printf '00%.0s' $(seq 1 254))
# Ethernet (dst pg0's MAC, src the client), IPv4 10.1.1.10 -> 10.0.0.2
# UDP 1000 -> 2000, 254 bytes of payload.
DATA=${MAC0HEX}0200000000020800450001160000400040112${CSUM_DATA}0a01010a0a00000203e807d00102$PAYLOAD

raw_stream() { # name source hex [rate] [worker]
  local rate="" worker=""
  [ -n "${4:-}" ] && rate="rate $4"
  [ -n "${5:-}" ] && worker="worker $5"
  cli packet-generator new "name $1 limit 0 $rate $worker node ethernet-input source $2 size $((${#3} / 2))-$((${#3} / 2)) data { hex 0x$3 }"
}

# A frame as hex with every checksum right, for the rows pg's header
# grammar cannot express (an ICMP error with its inner packet, a
# fragment, GRE, a TTL of 1): frame <kind> <args>, kinds below.
frame() {
  python3 - "$@" <<'PY'
import struct, sys

def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff

def ip4(src, dst, proto, payload, ttl=64, ident=0x1234, flags_off=0x4000):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident,
                      flags_off, ttl, proto, 0, inet(src), inet(dst))
    hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
    return hdr + payload

def inet(a):
    return bytes(int(x) for x in a.split("."))

def udp(sport, dport, payload, src=None, dst=None):
    length = 8 + len(payload)
    seg = struct.pack("!HHHH", sport, dport, length, 0) + payload
    if src:
        pseudo = inet(src) + inet(dst) + struct.pack("!BBH", 0, 17, length)
        c = csum(pseudo + seg) or 0xffff
        seg = seg[:6] + struct.pack("!H", c) + seg[8:]
    return seg

def icmp(t, code, rest, payload):
    msg = struct.pack("!BBHI", t, code, 0, rest) + payload
    return msg[:2] + struct.pack("!H", csum(msg)) + msg[4:]

def eth(dst, src, payload):
    return bytes.fromhex(dst.replace(":", "")) + bytes.fromhex(src.replace(":", "")) + b"\x08\x00" + payload

kind, a = sys.argv[1], sys.argv[2:]
pad = bytes(range(254))
if kind == "udp-ttl":  # dmac smac src dst sport dport ttl
    p = ip4(a[2], a[3], 17, udp(int(a[4]), int(a[5]), pad, a[2], a[3]), ttl=int(a[6]))
elif kind == "echo":  # dmac smac src dst ident
    p = ip4(a[2], a[3], 1, icmp(8, 0, (int(a[4]) << 16) | 1, pad))
elif kind == "error":  # dmac smac src dst inner_src inner_dst inner_sport inner_dport
    inner = ip4(a[4], a[5], 17, udp(int(a[6]), int(a[7]), bytes(32), a[4], a[5]))
    p = ip4(a[2], a[3], 1, icmp(3, 3, 0, inner))
elif kind == "gre":  # dmac smac src dst
    p = ip4(a[2], a[3], 47, struct.pack("!HH", 0, 0x0800) + pad)
elif kind == "frag":  # dmac smac src dst sport dport which(1|2)
    data = bytes(1200)
    seg = udp(int(a[4]), int(a[5]), data, a[2], a[3])
    if a[6] == "1":
        p = ip4(a[2], a[3], 17, seg[:600], ident=0x4242, flags_off=0x2000)
    else:
        p = ip4(a[2], a[3], 17, seg[600:], ident=0x4242, flags_off=600 // 8)
else:
    sys.exit("frame: unknown kind " + kind)
print(eth(a[0], a[1], p).hex())
PY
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
  cli show errors | grep -E "bng-ipoe|cgnat" | sed 's/^/    /' || true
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

# A stream of a fixed count, run once saturated and read when it is
# done: for the rows whose packets must not repeat (a flow's first).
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
  cli show errors | grep -E "bng-ipoe|cgnat" | sed 's/^/    /' || true
  cli packet-generator disable
  cli packet-generator delete "$label-once"
}

forward_stream() { raw_stream "$1" pg0 "$DATA" "$2"; }
# pg's field edits: "a-b" increments the field per packet over the
# range, "a+b" draws it at random; the payload term after the last
# header is required, and "incrementing N" there is its shape (a
# counting byte pattern), not a field's.
PAYLOAD_TERM="incrementing 8"
port_range() { # start count
  [ "$2" -gt 1 ] && echo "$1-$(($1 + $2 - 1))" || echo "$1"
}
# The inside flows: the client's port 1000 to 10.0.0.2, the remote port
# cycling over N values so each is a flow of one inside endpoint (one
# EIM entry, one outside port, N sessions: a subscriber's flows share
# the port under EIM, rfc4787 REQ-1).
in2out_flows() { # name n [rate] [worker]
  local rate="" worker=""
  [ -n "${3:-}" ] && rate="rate $3"
  [ -n "${4:-}" ] && worker="worker $4"
  cli packet-generator new "name $1 limit 0 $rate $worker node ethernet-input source pg0 size 300-300 data { IP4: 02:00:00:00:00:02 -> $MAC0 UDP: 10.1.1.10 -> 10.0.0.2 UDP: 1000 -> $(port_range 2000 $2) $PAYLOAD_TERM }"
}
# The outside flows to the mapping's port: the remote's source port
# cycling over the same N values, so each hits the session the in2out
# side made (or, with no session, is admitted under EIF to the open
# port).
out2in_flows() { # name n outside-port [rate] [worker]
  local rate="" worker=""
  [ -n "${4:-}" ] && rate="rate $4"
  [ -n "${5:-}" ] && worker="worker $5"
  cli packet-generator new "name $1 limit 0 $rate $worker node ethernet-input source pg1 size 300-300 data { IP4: 02:00:00:00:00:03 -> $MAC1 UDP: 10.0.0.2 -> 100.64.0.10 UDP: $(port_range 2000 $2) -> $3 $PAYLOAD_TERM }"
}
# With workers, the on-owner rows run their stream on the mapping's
# owner (bng_qos's pick, read back after the install; pg numbers its
# workers from 0 for thread 1); the handoff rows below place streams
# on every worker.
OWNER_W=""
owner_worker() {
  [ "$WORKERS" -gt 0 ] || return 0
  local t
  t=$(cli show cgnat mappings | grep -oE "owner thread [0-9]+" | head -1 | awk '{print $3}')
  OWNER_W=$((t - 1))
  echo "the mapping's owner is thread $t (pg worker $OWNER_W)"
}
one_in2out() { in2out_flows "$1" 1 "$2" "$OWNER_W"; }
# A worker with no polling input node sleeps in epoll between the
# frames its queue receives (VPP's unix-epoll-input on a worker whose
# pg-input is idle), and the wake lands in the first node dispatched
# after it: the owner copy read 5000 to 15000 clocks a packet and its
# queue overflowed while the owner slept (found 2026-11-23 on the
# hairpin row, perf showed the owner thread in epoll_wait). A deployed
# worker always polls its NIC, so a worker that receives handoffs but
# sends nothing in a row is kept polling with one packet a second to
# the box's own address: pg-input polls while any stream of the worker
# is enabled, and the packet touches no cgnat node.
keep_awake() { # worker
  cli packet-generator new "name awake-w$1 limit 0 rate 1 worker $1 node ethernet-input source pg1 size 64-64 data { IP4: 02:00:00:00:00:03 -> $MAC1 UDP: 10.0.0.2 -> 10.0.0.1 UDP: 9 -> 9 $PAYLOAD_TERM }"
}
drop_awake() { cli packet-generator delete "awake-w$1"; }
# The outside port the inside flow 1000/udp was given: read from the
# session table after the first in2out row.
one_out2in() { out2in_flows "$1" 1 "$OUTSIDE_PORT" "$2" "$OWNER_W"; }
k_in2out() { in2out_flows "$1" 1000 "$2" "$OWNER_W"; }
k_out2in() { out2in_flows "$1" 1000 "$OUTSIDE_PORT" "$2" "$OWNER_W"; }

FWD_NODES="bng-ipoe-input cgnat-in2out ip4-lookup ip4-rewrite pg1-output"
O2I_NODES="cgnat-out2in ip4-lookup bng-ipoe-encap4 pg0-output"

echo "===== cgnat Clocks/Packet (workers $WORKERS, many $SESSIONS_MANY)"
session
measure forward forward_stream 50000 $FWD_NODES

pool
session vrf 7
measure forward-natless forward_stream 50000 $FWD_NODES
session

mapping
sleep 1
cli show cgnat pools
cli show cgnat mappings
owner_worker
measure in2out one_in2out 50000 $FWD_NODES
cli show cgnat sessions
OUTSIDE_PORT=$(cli show cgnat sessions | grep -oE "as 100\.64\.0\.10:[0-9]+" | head -1 | cut -d: -f2 || true)
OUTSIDE_PORT=${OUTSIDE_PORT:-1024}
echo "the flow 10.1.1.10:1000 was given outside port $OUTSIDE_PORT"
measure out2in one_out2in 50000 $O2I_NODES

echo "===== the vbng #456 rows: icmp, hairpin, fragments, portless, ttl"
SUB_MAC=02:00:00:00:00:02
CORE_MAC=02:00:00:00:00:03
# An Echo Request from the session with identifier 1000: one ICMP flow
# through in2out, against the in2out row above (rfc5508 3.1).
ECHO_HEX=$(frame echo "$MAC0" $SUB_MAC 10.1.1.10 10.0.0.2 1000)
echo_stream() { raw_stream "$1" pg0 "$ECHO_HEX" "$2" "$OWNER_W"; }
measure icmp-echo echo_stream 50000 $FWD_NODES
cli show cgnat sessions | grep icmp || true

# A Destination Unreachable from the core about the session's UDP flow
# as translated (inner source 100.64.0.10:OUTSIDE_PORT): the error path
# of out2in (rfc5508 4.2.1), the owner from the inner source port.
ERR_O2I_HEX=$(frame error "$MAC1" $CORE_MAC 10.0.0.2 100.64.0.10 100.64.0.10 10.0.0.2 "$OUTSIDE_PORT" 2000)
err_o2i_stream() { raw_stream "$1" pg1 "$ERR_O2I_HEX" "$2" "$OWNER_W"; }
measure icmp-error-out2in err_o2i_stream 50000 $O2I_NODES

# The subscriber's Port Unreachable about an inbound datagram to its
# port 1000: the error path of in2out (rfc5508 4.2.2).
ERR_I2O_HEX=$(frame error "$MAC0" $SUB_MAC 10.1.1.10 10.0.0.2 10.0.0.2 10.1.1.10 2000 1000)
err_i2o_stream() { raw_stream "$1" pg0 "$ERR_I2O_HEX" "$2" "$OWNER_W"; }
measure icmp-error-in2out err_i2o_stream 50000 $FWD_NODES

# A second session and mapping; its owner is bng_qos's pick for its
# address, so the row reads both owners and says whether the hairpin
# took the named next (one worker) or the out2in frame queue (two).
cli bng_ipoe session interface pg0 client-ip 10.1.1.11 client-mac 02:00:00:00:00:04 local-mac $MAC0 mss 1460 1440
cli cgnat mapping pool 1 table 0 inside 10.1.1.11 port pg0 block 100.64.0.11 1024-1535
sleep 1
cli show cgnat mappings | grep owner
# The receiver opens its port 1000 toward the core once, so its EIM
# entry exists and the hairpinned flow finds an open mapping.
cli packet-generator new "name hp-open limit 1 node ethernet-input source pg0 size 300-300 data { IP4: 02:00:00:00:00:04 -> $MAC0 UDP: 10.1.1.11 -> 10.0.0.2 UDP: 1000 -> 2000 $PAYLOAD_TERM }"
cli packet-generator enable
sleep 1
cli packet-generator disable
cli packet-generator delete hp-open
HP_PORT=$(cli show cgnat sessions 10.1.1.11 | grep -oE "as 100\.64\.0\.11:[0-9]+" | head -1 | cut -d: -f2 || true)
HP_PORT=${HP_PORT:-1024}
echo "the receiver 10.1.1.11:1000 was given outside port $HP_PORT"
# The receiver's owner sends nothing in this row: keep it polling.
HP_OWNER_W=""
if [ "$WORKERS" -gt 0 ]; then
  t=$(cli show cgnat mappings | grep 10.1.1.11 | grep -oE "owner thread [0-9]+" | awk '{print $3}')
  [ -n "$t" ] && [ $((t - 1)) -ne "$OWNER_W" ] && HP_OWNER_W=$((t - 1)) && keep_awake "$HP_OWNER_W"
fi
hairpin_stream() {
  local rate="" worker=""
  [ -n "${2:-}" ] && rate="rate $2"
  [ -n "$OWNER_W" ] && worker="worker $OWNER_W"
  cli packet-generator new "name $1 limit 0 $rate $worker node ethernet-input source pg0 size 300-300 data { IP4: $SUB_MAC -> $MAC0 UDP: 10.1.1.10 -> 100.64.0.11 UDP: 1000 -> $HP_PORT $PAYLOAD_TERM }"
}
measure hairpin hairpin_stream 50000 bng-ipoe-input cgnat-in2out cgnat-out2in-owner ip4-lookup bng-ipoe-encap4 pg0-output
cli show cgnat sessions 10.1.1.11 || true
[ -n "$HP_OWNER_W" ] && drop_awake "$HP_OWNER_W"
cli cgnat mapping del table 0 inside 10.1.1.11
cli bng_ipoe session del interface pg0 client-ip 10.1.1.11

# Two-fragment datagrams of the session's flow: both fragments visit
# the shallow reassembly, the second is keyed by the first's ports.
FRAG1_HEX=$(frame frag "$MAC0" $SUB_MAC 10.1.1.10 10.0.0.2 1000 2000 1)
FRAG2_HEX=$(frame frag "$MAC0" $SUB_MAC 10.1.1.10 10.0.0.2 1000 2000 2)
frag_stream() {
  raw_stream "$1-a" pg0 "$FRAG1_HEX" "$2" "$OWNER_W"
  raw_stream "$1-b" pg0 "$FRAG2_HEX" "$2" "$OWNER_W"
}
frag_delete() { cli packet-generator delete "$1-a"; cli packet-generator delete "$1-b"; }
echo "--- fragments, paced 50000pps"
frag_stream frag-paced 25000
cli packet-generator enable
sample $FWD_NODES ip4-sv-reassembly-custom-next
cli packet-generator disable
frag_delete frag-paced
echo "--- fragments, saturated"
frag_stream frag-sat ""
cli packet-generator enable
sample $FWD_NODES ip4-sv-reassembly-custom-next
cli packet-generator disable
frag_delete frag-sat
cli show cgnat pools | grep -E "fragments"

# GRE from the session: dropped and counted, ICMP 3,2 once a second.
GRE_HEX=$(frame gre "$MAC0" $SUB_MAC 10.1.1.10 10.0.0.2)
gre_stream() { raw_stream "$1" pg0 "$GRE_HEX" "$2" "$OWNER_W"; }
measure portless gre_stream 50000 bng-ipoe-input cgnat-in2out ip4-icmp-error
cli show cgnat mappings | grep -oE "portless [0-9]+" | head -1

# The session's flow with TTL 1: passed untranslated, the rewrite's
# Time Exceeded quoting it (rfc5508 7.2).
TTL_HEX=$(frame udp-ttl "$MAC0" $SUB_MAC 10.1.1.10 10.0.0.2 1000 2000 1)
ttl_stream() { raw_stream "$1" pg0 "$TTL_HEX" "$2" "$OWNER_W"; }
measure ttl-pass ttl_stream 50000 bng-ipoe-input cgnat-in2out ip4-lookup ip4-rewrite ip4-icmp-error

echo "===== the vbng #457 rows: the destination bypass, a block range, a non-default table"
# A flow to a destination in the pool's no-translate set (rfc6888
# REQ-6): the remote port has no session, so the owner's miss path
# runs the match and passes the packet untranslated, every packet
# (design/cgnat.md, the third section's budget). Four entries with the
# match last, then thirty-two; the set is cleared after, so the rows
# below translate.
bypass_flows() { # name [rate]
  local rate=""
  [ -n "${2:-}" ] && rate="rate $2"
  cli packet-generator new "name $1 limit 0 $rate ${OWNER_W:+worker $OWNER_W} node ethernet-input source pg0 size 300-300 data { IP4: 02:00:00:00:00:02 -> $MAC0 UDP: 10.1.1.10 -> 10.0.0.2 UDP: 1000 -> 3000 $PAYLOAD_TERM }"
}
cli cgnat destinations pool 1 192.0.2.0/24 198.51.100.0/24 203.0.113.0/24 10.0.0.2/32
measure bypass bypass_flows 50000 $FWD_NODES
DESTS=""
for i in $(seq 1 31); do DESTS="$DESTS 10.200.$i.0/24"; done
cli cgnat destinations pool 1 $DESTS 10.0.0.2/32
measure bypass-32 bypass_flows 50000 $FWD_NODES
cli cgnat destinations pool 1
cli show cgnat pools | grep -E "bypassed|destinations"

# The mapping's block a range of sixteen block sizes (8192 ports), a
# deterministic pool's shape (rfc7422 2 step 2): one block entry, the
# keyed slot over the range, sixteen owner entries; the one-flow rows
# again on it. The reshape ends the mapping's sessions (a block of
# another length is another block), so the rows create their own.
cli cgnat mapping pool 1 table 0 inside 10.1.1.10 port pg0 block 100.64.0.10 1024-9215
sleep 1
cli show cgnat mappings | head -3
measure in2out-range one_in2out 50000 $FWD_NODES
RANGE_PORT=$(cli show cgnat sessions | grep -oE "as 100\.64\.0\.10:[0-9]+" | head -1 | cut -d: -f2 || true)
RANGE_PORT=${RANGE_PORT:-1024}
echo "the flow 10.1.1.10:1000 was given outside port $RANGE_PORT in the range"
range_out2in() { out2in_flows "$1" 1 "$RANGE_PORT" "$2" "$OWNER_W"; }
measure out2in-range range_out2in 50000 $O2I_NODES

# The one-flow rows with the session and its mapping in table 100 and
# the pool listing both inside tables (ADR 0062 point 9; rfc6598 4):
# the table is a number in every key, so the rows should read as the
# table 0 ones. The translated packet continues in table 100, which
# holds the core route; the reply enters table 0, where the DPO is.
cli ip table add 100
cli ip route add 10.0.0.0/8 table 100 via 10.0.0.2 pg1
pool inside-table 100
cli cgnat mapping del table 0 inside 10.1.1.10
session vrf 100
cli cgnat mapping pool 1 table 100 inside 10.1.1.10 port pg0 block 100.64.0.11 1024-1535
sleep 1
owner_worker
measure in2out-vrf one_in2out 50000 $FWD_NODES
VRF_PORT=$(cli show cgnat sessions | grep -oE "as 100\.64\.0\.11:[0-9]+" | head -1 | cut -d: -f2 || true)
VRF_PORT=${VRF_PORT:-1024}
vrf_out2in() { # name [rate]
  local rate=""
  [ -n "${2:-}" ] && rate="rate $2"
  cli packet-generator new "name $1 limit 0 $rate ${OWNER_W:+worker $OWNER_W} node ethernet-input source pg1 size 300-300 data { IP4: 02:00:00:00:00:03 -> $MAC1 UDP: 10.0.0.2 -> 100.64.0.11 UDP: 2000 -> $VRF_PORT $PAYLOAD_TERM }"
}
measure out2in-vrf vrf_out2in 50000 $O2I_NODES
cli cgnat mapping del table 100 inside 10.1.1.10
session
mapping
sleep 1
owner_worker
# The one-flow session again for the rows below, which quote it.
one_in2out reprime ""
cli packet-generator enable
sleep 1
cli packet-generator disable
cli packet-generator delete reprime
OUTSIDE_PORT=$(cli show cgnat sessions | grep -oE "as 100\.64\.0\.10:[0-9]+" | head -1 | cut -d: -f2 || true)
OUTSIDE_PORT=${OUTSIDE_PORT:-1024}

echo "===== a thousand flows"
measure in2out-1k k_in2out 50000 $FWD_NODES
cli show cgnat pools | grep sessions
measure out2in-1k k_out2in 50000 $O2I_NODES
cli show cgnat pools | grep sessions

echo "===== $SESSIONS_MANY flows (pg cycles the remote port per remote address, one stream per remote)"
# Each stream: a remote address beyond the core route (the connected
# subnet's other hosts would glean) and 65535 remote ports of it; the
# streams together make the flow count. Primed saturated once so the
# tables hold every flow, then measured with the same cycle, every
# packet a hit.
STREAMS=$(( (SESSIONS_MANY + 65534) / 65535 ))
many_in2out() { # name limit [rate]
  local rate="" worker=""
  [ -n "${3:-}" ] && rate="rate $3"
  [ -n "$OWNER_W" ] && worker="worker $OWNER_W"
  for i in $(seq 1 $STREAMS); do
    cli packet-generator new "name $1-$i limit $2 $rate $worker node ethernet-input source pg0 size 300-300 data { IP4: 02:00:00:00:00:02 -> $MAC0 UDP: 10.1.1.10 -> 10.2.$((i / 256)).$((i % 256)) UDP: 1000 -> 1-65535 $PAYLOAD_TERM }"
  done
}
many_in2out many-prime 65535
cli packet-generator enable
sleep 5
cli packet-generator disable
cli show cgnat pools | grep sessions
for i in $(seq 1 $STREAMS); do cli packet-generator delete "many-prime-$i"; done
many_delete() { for i in $(seq 1 $STREAMS); do cli packet-generator delete "$1-$i"; done; }
echo "--- in2out-many, saturated"
many_in2out many-sat 0
cli packet-generator enable
sample $FWD_NODES
cli packet-generator disable
many_delete many-sat
cli show memory main-heap | head -3

echo "===== first-packet: $SESSIONS_FIRST packets, each a flow's first"
# A fresh mapping with two blocks (1024 ports); the inside port cycles
# over them and the remote port over its range, so the pairs repeat
# only after two million packets: every packet creates a session, the
# first 1024 take a port, and with the UDP timeout at one second the
# lazy expiry's look frees as it goes.
cli cgnat pool id 1 del
pool udp-timeout 1
mapping block 100.64.0.10 1536-2047
sleep 1
owner_worker
FIRST_REMOTE=10.0.0.2
first_stream() { # name
  cli packet-generator new "name $1 limit $SESSIONS_FIRST ${OWNER_W:+worker $OWNER_W} node ethernet-input source pg0 size 300-300 data { IP4: 02:00:00:00:00:02 -> $MAC0 UDP: 10.1.1.10 -> $FIRST_REMOTE UDP: 1000-2023 -> 2000-65535 $PAYLOAD_TERM }"
}
measure_once first-packet first_stream $FWD_NODES
cli show cgnat pools | grep -E "sessions|drops"
# The same flows' worth to another remote: the first pass touched the
# tables' pages for the first time (a bihash arena is populated on
# first touch) and filled the session pool; this pass creates new
# sessions into warm tables, every create freeing one expired session
# (the UDP timeout is one second): the steady-state create row.
sleep 2
FIRST_REMOTE=10.2.0.1
measure_once first-packet-warm first_stream $FWD_NODES
cli show cgnat pools | grep -E "sessions|drops"
# The create on a range of sixteen block sizes (8192 ports, osvbng
# #457): the keyed slot over the range and the probe past a taken one,
# against the cold row above.
cli cgnat pool id 1 del
pool udp-timeout 1
cli cgnat mapping pool 1 table 0 inside 10.1.1.10 port pg0 block 100.64.0.10 1024-9215
sleep 1
owner_worker
FIRST_REMOTE=10.0.0.2
measure_once first-packet-range first_stream $FWD_NODES
cli show cgnat pools | grep -E "sessions|drops"

echo "===== rtt: one flow at one packet per second over a minute, the in-dataplane time of each packet"
# ADR 0062 point 6's scenario (5), CGN-94: v0 handed every packet to
# an owner that slept, and a subscriber's ping showed two populations.
# The trace's timestamps give each packet's time from pg-input to the
# last node it visited; the distribution is printed, a second
# population is the finding.
cli clear trace
cli trace add pg-input 100
one_in2out rtt 1
cli packet-generator configure rtt limit 60
cli packet-generator enable
sleep 62
cli packet-generator disable
cli show trace max 100 | awk '
  /^Packet [0-9]+/ { if (first != "") { printf "%.1f\n", (last - first) * 1e6 }; first = ""; next }
  /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]:[0-9]+: / {
    split($1, t, ":"); s = t[1] * 3600 + t[2] * 60 + t[3] + t[4] / 1e6
    if (first == "") first = s; last = s; next }
  END { if (first != "") printf "%.1f\n", (last - first) * 1e6 }' | sort -n > /tmp/rtt.txt
n=$(wc -l < /tmp/rtt.txt)
echo "rtt: $n packets, in-dataplane microseconds min $(head -1 /tmp/rtt.txt) median $(sed -n "$(( (n + 1) / 2 ))p" /tmp/rtt.txt) p90 $(sed -n "$(( (n * 9 + 9) / 10 ))p" /tmp/rtt.txt) max $(tail -1 /tmp/rtt.txt)"
echo "rtt: distribution (microseconds, rounded to 10): $(awk '{ b = int($1 / 10) * 10; c[b]++ } END { for (b in c) printf "%s:%d ", b, c[b] }' /tmp/rtt.txt | tr " " "\n" | sort -n | tr "\n" " ")"
cli packet-generator delete rtt
cli clear trace

echo "===== pool-flap under in2out"
cli cgnat pool id 1 del
pool
mapping
sleep 1
owner_worker
one_in2out flap-sat ""
cli packet-generator enable
cli clear runtime
cli clear errors
sleep 2
for i in 1 2 3; do
  cli cgnat pool id 1 del
  pool
  mapping
  sleep 1
done
sample $FWD_NODES
cli packet-generator disable
cli packet-generator delete flap-sat
cli show cgnat pools | grep barriers

echo "===== churn: 1000 mappings up and down 5 times under in2out"
one_in2out churn-sat ""
cli packet-generator enable
cli clear runtime
cli clear errors
cli cgnat churn pool 1 table 0 base 10.1.2.0 outside 100.64.0.20 count 1000 rounds 5
sample $FWD_NODES cgnat-mapping-apply cgnat-sweep
cli packet-generator disable
cli packet-generator delete churn-sat
cli show cgnat pools | grep -E "mappings|barriers"

if [ "$WORKERS" -ge 2 ]; then
  SENDERS=${HANDOFF_SENDERS:-$(seq -s ' ' 0 $((WORKERS - 1)))}
  echo "===== handoff: workers $SENDERS send, the owner translates"
  cli show memory main-heap | head -3
  cli show cgnat mappings | grep owner
  # An owner that is not a sender (the far-socket case) is kept polling.
  OWNER_AWAKE=""
  case " $SENDERS " in *" $OWNER_W "*) ;; *) OWNER_AWAKE=1; keep_awake "$OWNER_W" ;; esac
  for load in saturated paced; do
    rate=""
    [ "$load" = paced ] && rate="${HANDOFF_PPS:-2000000}"
    echo "--- in2out-handoff, $load from workers $SENDERS"
    for w in $SENDERS; do in2out_flows "i2o-w$w" 1 "$rate" "$w"; done
    cli packet-generator enable
    sample cgnat-in2out ip4-lookup
    cli packet-generator disable
    for w in $SENDERS; do cli packet-generator delete "i2o-w$w"; done
    echo "--- out2in-handoff, $load from workers $SENDERS"
    for w in $SENDERS; do out2in_flows "o2i-w$w" 1 "$OUTSIDE_PORT" "$rate" "$w"; done
    cli packet-generator enable
    sample cgnat-out2in cgnat-out2in-owner ip4-lookup
    cli packet-generator disable
    for w in $SENDERS; do cli packet-generator delete "o2i-w$w"; done
  done
  [ -n "$OWNER_AWAKE" ] && drop_awake "$OWNER_W"

  echo "===== beside: the session saturates its owner, a thousand mappings send one packet a second each from another worker"
  # ADR 0062 point 6's scenario (6). A thousand sessions and mappings
  # on 10.1.3.0/22 with blocks of 100.64.0.20 upward; their owners are
  # bng_qos's picks, so about a quarter of them share the saturated
  # owner. The paced stream cycles their sources from a worker that is
  # not the owner; the trace on that worker gives each packet's time
  # from pg-input to its last node there (the handoff), and the owner
  # node's counters give what arrived. The thousand's loss is their
  # mappings' in2out counters against the packets sent.
  OTHER_W=$(( (OWNER_W + 1) % WORKERS ))
  # The thousand's owners are every worker; those that neither saturate
  # nor send are kept polling, as deployed workers are.
  for w in $(seq 0 $((WORKERS - 1))); do
    [ "$w" -ne "$OWNER_W" ] && [ "$w" -ne "$OTHER_W" ] && keep_awake "$w"
  done
  for i in $(seq 0 999); do
    addr="10.1.$((3 + i / 256)).$((i % 256))"
    blk=$((20 + i / 126)); off=$((i % 126))
    cli bng_ipoe session interface pg0 client-ip $addr client-mac 02:00:00:01:$(printf '%02x:%02x' $((i / 256)) $((i % 256))) local-mac $MAC0 mss 1460 1440 >/dev/null
    cli cgnat mapping pool 1 table 0 inside $addr port pg0 block 100.64.0.$blk $((1024 + off * 512))-$((1024 + off * 512 + 511)) >/dev/null
  done
  sleep 2
  echo "the thousand's owners: $(cli show cgnat mappings | grep -oE 'owner thread [0-9]+' | sort | uniq -c | tr '\n' ';')"
  one_in2out beside-sat ""
  # The source MAC and address ranges have the same length, so pg's
  # per-packet increments stay in step and each packet carries its
  # session's own MAC: bng-ipoe-input's anti-spoof filter drops a
  # source behind another session's MAC (the first run of this row
  # sent the thousand from one MAC and only one in a thousand passed).
  cli packet-generator new "name beside-k limit 0 rate 1000 worker $OTHER_W node ethernet-input source pg0 size 300-300 data { IP4: 02:00:00:01:00:00-02:00:00:01:03:e7 -> $MAC0 UDP: 10.1.3.0-10.1.6.231 -> 10.0.0.2 UDP: 1000 -> 2000 $PAYLOAD_TERM }"
  cli clear trace
  cli trace add pg-input 1000
  cli clear runtime
  cli clear errors
  cli packet-generator enable
  sleep 10
  cli packet-generator disable
  # The ten seconds' own runtime, read without the clear a sample
  # would do first: the sent count below comes from the same readout.
  printf '%-22s %14s %14s %12s\n' node clocks/pkt vectors/call pkts
  cli show runtime | awk '/^Thread [0-9]+/ {t=$2} $1=="cgnat-in2out" {printf "%-22s %14s %14s %12s  thread %s\n", $1, $6, $7, $4, t}'
  cli show errors | grep -E "cgnat" | sed 's/^/    /' || true
  cli show trace max 1000 | awk '
    /^Packet [0-9]+/ { if (first != "") { printf "%.1f\n", (last - first) * 1e6 }; first = ""; next }
    /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]:[0-9]+: / {
      split($1, t, ":"); s = t[1] * 3600 + t[2] * 60 + t[3] + t[4] / 1e6
      if (first == "") first = s; last = s; next }
    END { if (first != "") printf "%.1f\n", (last - first) * 1e6 }' | sort -n > /tmp/beside.txt
  n=$(wc -l < /tmp/beside.txt)
  if [ "$n" -gt 0 ]; then
    echo "beside: $n traced packets of the thousand, in-dataplane microseconds on the sending worker min $(head -1 /tmp/beside.txt) median $(sed -n "$(( (n + 1) / 2 ))p" /tmp/beside.txt) p90 $(sed -n "$(( (n * 9 + 9) / 10 ))p" /tmp/beside.txt) max $(tail -1 /tmp/beside.txt)"
  fi
  sent=$(cli show runtime | awk '/^Thread/ {t=$2} $1=="pg-input" && t==1+'"$OTHER_W"' {print $4}' | head -1)
  got=$(cli show cgnat mappings | awk '/10\.1\.[3-6]\./ { getline; for (i = 1; i <= NF; i++) if ($i == "in2out") s += $(i+1) } END { print s + 0 }')
  echo "beside: the thousand sent $sent packets in ten seconds (one a second each), their owners counted $got"
  cli clear trace
  cli packet-generator delete beside-sat
  cli packet-generator delete beside-k
  for w in $(seq 0 $((WORKERS - 1))); do
    [ "$w" -ne "$OWNER_W" ] && [ "$w" -ne "$OTHER_W" ] && drop_awake "$w"
  done
fi

cli show memory main-heap | head -3
cli show cgnat pools
