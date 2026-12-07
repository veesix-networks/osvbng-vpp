#!/bin/bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0
#
# Runs INSIDE the builder container: what a storm of Router
# Solicitations costs the main thread, and whether each subscriber of
# one circuit gets its answer (osvbng ADR 0089). One active group on
# circuits that match any inner tag (pg0.100 and up: one S-VLAN each, a
# C-VLAN per subscriber), programmed by CLI. Scenarios:
#
#   rs-64         one RS from each of 64 C-VLANs of one S-VLAN inside a
#                 second, each with its own MAC, link-local and Source
#                 Link-Layer Address option: how many are answered
#   rs-storm      every subscriber of STORM_CIRCUITS circuits of
#                 STORM_LINES C-VLANs each soliciting about once a
#                 second: the RS handed over a second, the RAs sent, and
#                 the clocks of the three main-thread nodes that carry
#                 them (bng-srg-rs, bng-srg-ra-process, pg0-output)
#   rs-flood      one subscriber alone at FLOOD_PPS: what its flood
#                 costs and what it spends of the others' budget
#   ra-states     RA_STATES more circuits with a listener each: what
#                 the unsolicited timers of that many states cost the
#                 RA process, and the storm again beside them
#
# Then the shows: a PPPoE link's add (how many RAs it sends at once)
# and the ND node's drop counters against the packets sent. Release
# build only; the rig measures and shows and asserts nothing (the osvbng
# lab's Robot suites are the proofs).

set -euo pipefail

B=/work/vpp/build-root/build-vpp-native/vpp
export LD_LIBRARY_PATH=$B/lib/x86_64-linux-gnu
mkdir -p /run/vpp

MEASURE_SECONDS=${MEASURE_SECONDS:-5}
STORM_CIRCUITS=${STORM_CIRCUITS:-8}
STORM_LINES=${STORM_LINES:-4000}
FLOOD_PPS=${FLOOD_PPS:-100000}
RA_STATES=${RA_STATES:-4000}

cat > /tmp/perf-startup.conf <<CONF
unix { nodaemon log /tmp/vpp.log cli-listen /run/vpp/cli.sock gid 0 }
socksvr { socket-name /run/vpp/api.sock }
cpu { main-core 0 }
memory { main-heap-size 1G }
statseg { size 256M }
buffers { buffers-per-numa 65536 }
plugins {
  path $B/lib/x86_64-linux-gnu/vpp_plugins
  plugin dpdk_plugin.so { disable }
  plugin bng_srg_plugin.so { enable }
}
CONF

$B/bin/vpp -c /tmp/perf-startup.conf &
until $B/bin/vppctl -s /run/vpp/cli.sock show version >/dev/null 2>&1; do sleep 1; done
cli() { $B/bin/vppctl -s /run/vpp/cli.sock "$@"; }

# The circuits: S-VLAN 100 and up, any C-VLAN, all in one group.
cli create packet-generator interface pg0
cli set interface state pg0 up
CIRCUITS=""
for i in $(seq 0 $((STORM_CIRCUITS - 1))); do
  s=$((100 + i))
  cli create sub-interfaces pg0 $s dot1q $s inner-dot1q any
  cli set interface state pg0.$s up
  CIRCUITS="$CIRCUITS pg0.$s"
done
cli bng srg group g1 vmac 02:00:5e:00:01:01 $(for c in $CIRCUITS; do printf 'interface %s ' "$c"; done)
for c in $CIRCUITS; do
  cli bng srg nd $c enable
  cli bng srg ra $c interval 600
done
cli bng srg state g1 active
cli show bng srg ra

# An RS from fe80::a0:ff:fe00:1 to all-routers with no option, as an
# IPv6 packet: the tags and the MAC are outside the ICMPv6 checksum, so
# one packet serves every C-VLAN of a stream.
RS6=$(python3 - <<'EOF'
src = bytes.fromhex("fe8000000000000000a000fffe000001")
dst = bytes.fromhex("ff020000000000000000000000000002")
icmp = bytearray.fromhex("8500000000000000")
pseudo = src + dst + len(icmp).to_bytes(4, "big") + b"\0\0\0" + bytes([58])
data = pseudo + bytes(icmp)
s = sum(int.from_bytes(data[i:i+2], "big") for i in range(0, len(data), 2))
while s >> 16: s = (s & 0xffff) + (s >> 16)
icmp[2:4] = ((~s) & 0xffff).to_bytes(2, "big")
print((bytes.fromhex("6000000000083aff") + src + dst + bytes(icmp)).hex())
EOF
)

# rs-64: 64 whole frames, each its own subscriber in every field.
python3 - > /tmp/rs64.cli <<'EOF'
for n in range(1, 65):
    mac = bytes([0x02, 0xa0, 0, 0, 0, n])
    ll = bytes.fromhex("fe80000000000000") + bytes([0x00, 0xa0, 0, 0xff, 0xfe, 0, 0, n])
    dst = bytes.fromhex("ff020000000000000000000000000002")
    icmp = bytearray.fromhex("8500000000000000") + b"\x01\x01" + mac
    pseudo = ll + dst + len(icmp).to_bytes(4, "big") + b"\0\0\0" + bytes([58])
    data = pseudo + bytes(icmp)
    s = sum(int.from_bytes(data[i:i+2], "big") for i in range(0, len(data), 2))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    icmp[2:4] = ((~s) & 0xffff).to_bytes(2, "big")
    frame = (bytes.fromhex("333300000002") + mac + bytes.fromhex("81000064")
             + bytes.fromhex("8100") + n.to_bytes(2, "big") + bytes.fromhex("86dd")
             + bytes.fromhex("6000000000103aff") + ll + dst + bytes(icmp))
    print("packet-generator new name rs64-%d limit 1 node ethernet-input "
          "source pg0 size %d-%d data { hex 0x%s }" % (n, len(frame), len(frame), frame.hex()))
EOF

counters() {
  cli show errors | grep -E "bng-srg" | sed 's/^/    /' || true
  # The storm's circuits are the first RA states; the plugin's own
  # lines follow the last state.
  cli show bng srg ra | sed -n "1,$((STORM_CIRCUITS + 1))s/^/    /p"
  cli show bng srg ra | grep -E "^[0-9]+ RS" | sed 's/^/    /' || true
  cli show interface pg0 | grep -E "tx packets" | sed 's/^/    /' || true
}

# A process node's state is two words, so the columns are read from the
# right: calls, vectors, suspends, clocks, vectors/call.
runtime() { # nodes...
  printf '%-22s %12s %12s %14s\n' node calls vectors clocks
  for node in "$@"; do
    cli show runtime | awk -v n="$node" \
      '$1==n {printf "%-22s %12s %12s %14s\n", $1, $(NF-4), $(NF-3), $(NF-1)}'
  done
}

echo "===== rs-64: one RS from each of 64 C-VLANs of S-VLAN 100"
cli clear errors
cli clear interfaces
cli exec /tmp/rs64.cli
cli packet-generator enable
sleep 5
cli packet-generator disable
counters
for n in $(seq 1 64); do cli packet-generator delete rs64-$n >/dev/null; done

storm_streams() { # rate per stream
  for i in $(seq 0 $((STORM_CIRCUITS - 1))); do
    s=$((100 + i))
    cli packet-generator new "name storm-$s limit 0 rate $1 node ethernet-input source pg0 size 70-70 data { IP6: 02:a0:00:00:00:01 -> 33:33:00:00:00:02 vlan $s vlan 1-$STORM_LINES hex 0x$RS6 }"
  done
}
storm_delete() {
  for i in $(seq 0 $((STORM_CIRCUITS - 1))); do
    cli packet-generator delete storm-$((100 + i)) >/dev/null
  done
}

storm() { # label
  echo "===== $1: $((STORM_CIRCUITS * STORM_LINES)) subscribers, each soliciting once a second, $MEASURE_SECONDS s"
  storm_streams "$STORM_LINES"
  cli packet-generator enable
  sleep 5
  cli clear runtime
  cli clear errors
  cli clear interfaces
  sleep "$MEASURE_SECONDS"
  runtime bng-srg-nd bng-srg-rs bng-srg-ra-process pg0-output
  counters
  cli packet-generator disable
  storm_delete
  sleep 5
}
storm rs-storm

echo "===== rs-flood: one subscriber at ${FLOOD_PPS} pps beside the storm"
cli packet-generator new "name flood limit 0 rate $FLOOD_PPS node ethernet-input source pg0 size 70-70 data { IP6: 02:a0:00:00:00:01 -> 33:33:00:00:00:02 vlan 100 vlan 4001 hex 0x$RS6 }"
storm rs-flood
cli packet-generator delete flood >/dev/null

echo "===== ra-states: $RA_STATES more circuits, a listener each"
# Ungrouped circuits, one C-VLAN each: they speak from the port, which
# costs the RA process what a grouped one does.
python3 - "$RA_STATES" > /tmp/states.cli <<'EOF'
import sys
n = int(sys.argv[1])
for i in range(n):
    o, c = 1000 + i // 4000, 1 + i % 4000
    sub = 100000 + i
    print("create sub-interfaces pg0 %d dot1q %d inner-dot1q %d exact-match" % (sub, o, c))
    print("set interface state pg0.%d up" % sub)
    print("bng srg nd pg0.%d enable" % sub)
    print("bng srg ra pg0.%d interval 600" % sub)
    print("bng srg ra-listener pg0.%d mac 02:a0:00:00:00:01 ll fe80::a0:ff:fe00:1 "
          "outer-vlan %d inner-vlan %d" % (sub, o, c))
EOF
cli exec /tmp/states.cli >/dev/null
cli show bng srg ra | wc -l
# The initial advertisements of the new states are over after 40 s.
sleep 40
cli clear runtime
sleep "$MEASURE_SECONDS"
runtime bng-srg-ra-process
storm ra-states

echo "===== shows"
echo "--- a PPPoE link's add: the RAs it sends at once"
cli bng srg ra pg0.100 pppoe-session 7 client-mac 02:a0:00:00:00:01 outer-vlan 100 inner-vlan 9 group g1 interval 600 prefix 2001:db8:7::/64 2>&1 | sed 's/^/    /' || true
sleep 0.5
cli show bng srg ra | grep -E "Circuit|sess 7" | sed 's/^/    /' || true
echo "--- the ND node's drops against the packets sent (1000 rogue RAs)"
RA_ROGUE=$(python3 - <<'EOF'
src = bytes.fromhex("fe8000000000000000a000fffe000001")
dst = bytes.fromhex("ff020000000000000000000000000001")
icmp = bytearray.fromhex("86000000400000000000000000000000")
pseudo = src + dst + len(icmp).to_bytes(4, "big") + b"\0\0\0" + bytes([58])
data = pseudo + bytes(icmp)
s = sum(int.from_bytes(data[i:i+2], "big") for i in range(0, len(data), 2))
while s >> 16: s = (s & 0xffff) + (s >> 16)
icmp[2:4] = ((~s) & 0xffff).to_bytes(2, "big")
print((bytes.fromhex("6000000000103aff") + src + dst + bytes(icmp)).hex())
EOF
)
cli clear errors
cli packet-generator new "name rogue limit 1000 node ethernet-input source pg0 size 78-78 data { IP6: 02:a0:00:00:00:01 -> 33:33:00:00:00:01 vlan 100 vlan 5 hex 0x$RA_ROGUE }"
cli packet-generator enable
sleep 2
cli packet-generator disable
cli show errors | grep -E "bng-srg|error-drop" | sed 's/^/    /' || true
cli show memory main-heap | head -3
