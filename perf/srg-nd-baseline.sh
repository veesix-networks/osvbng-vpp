#!/bin/bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# Runs INSIDE the builder container: the bng_srg ND node's
# Clocks/Packet scenarios (ADR 0041), with one active group on pg0
# (virtual MAC 02:00:5e:00:01:01, gateway 2001:db8:1::1) programmed by
# CLI. Scenarios:
#
#   ns-gateway    NS for the gateway's global address from a subscriber:
#                 the validation, the gateway match and the NA built in
#                 place toward pg0
#   ns-other      NS for an address that is not a gateway: the drop
#   ra-guard      an RA from the subscriber side: the drop
#
# Then the shows: a DAD NS from :: for the gateway answered to
# all-nodes, the same NS with the group backup dropped and counted, an
# RS answered unicast by the RA sender after the delay, the unsolicited
# RA with a listener. Release build only; the rig measures and shows
# and asserts nothing (the osvbng lab's Robot suites are the proofs).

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
  plugin bng_srg_plugin.so { enable }
}
CONF

$B/bin/vpp -c /tmp/perf-startup.conf &
until $B/bin/vppctl -s /run/vpp/cli.sock show version >/dev/null 2>&1; do sleep 1; done
cli() { $B/bin/vppctl -s /run/vpp/cli.sock "$@"; }

cli create packet-generator interface pg0
cli set interface state pg0 up
cli set interface ip address pg0 2001:db8:1::1/64
cli bng srg group g1 vmac 02:00:5e:00:01:01 interface pg0
cli bng srg gateway g1 2001:db8:1::1
cli bng srg nd pg0 enable
cli bng srg ra pg0 interval 10 dns 2001:db8::53
cli bng srg state g1 active
cli show bng srg
cli show bng srg nd
cli show bng srg ra

# The frames, each with the ICMPv6 checksum fixed for its exact bytes
# (the node validates it): an NS for the gateway from the subscriber
# fe80::2a0:ff:fe00:1 (MAC 02:a0:00:00:00:01) with the source
# link-layer option, the same NS for 2001:db8:1::99, a DAD NS from ::
# for the gateway to its solicited-node group, an RA from the
# subscriber, an RS with the source link-layer option.
SUB=02a000000001
SUBLL=fe8000000000000000a000fffe000001
GW=20010db8000100000000000000000001
OTHER=20010db8000100000000000000000099
SOL=ff0200000000000000000001ff000001
NS_GW=333300000001${SUB}86dd6000000000203aff${SUBLL}${GW}8700$(printf '%04x' 0)00000000${GW}0101${SUB}
# To the other target's solicited-node group (rfc4291 2.7.1), which the
# mfib delivers locally; a unicast NS to an address VPP does not hold
# never reaches ip6-local.
SOL_OTHER=ff0200000000000000000001ff000099
NS_OTHER=3333ff000099${SUB}86dd6000000000203aff${SUBLL}${SOL_OTHER}8700$(printf '%04x' 0)00000000${OTHER}0101${SUB}
DAD=3333ff000001${SUB}86dd6000000000183aff00000000000000000000000000000000${SOL}8700$(printf '%04x' 0)00000000${GW}
RA_ROGUE=333300000001${SUB}86dd6000000000103aff${SUBLL}ff02000000000000000000000000000186000000400000000000000000000000
RS=333300000002${SUB}86dd6000000000103aff${SUBLL}ff02000000000000000000000000000285000000000000000101${SUB}

# ICMPv6 checksums: computed over the pseudo-header by a tiny python
# so a frame edit does not need a hand sum. The builder image has
# python3.
csum() { # hex frame -> hex frame with the ICMPv6 checksum filled
  python3 - "$1" <<'EOF'
import sys
f = bytes.fromhex(sys.argv[1])
ip = f[14:54]; icmp = bytearray(f[54:])
plen = len(icmp)
pseudo = ip[8:24] + ip[24:40] + plen.to_bytes(4, "big") + b"\0\0\0" + bytes([58])
icmp[2:4] = b"\0\0"
data = pseudo + bytes(icmp)
if len(data) % 2: data += b"\0"
s = sum(int.from_bytes(data[i:i+2], "big") for i in range(0, len(data), 2))
while s >> 16: s = (s & 0xffff) + (s >> 16)
icmp[2:4] = ((~s) & 0xffff).to_bytes(2, "big")
print((f[:54] + bytes(icmp)).hex())
EOF
}
NS_GW=$(csum "$NS_GW")
NS_OTHER=$(csum "$NS_OTHER")
DAD=$(csum "$DAD")
RA_ROGUE=$(csum "$RA_ROGUE")
RS=$(csum "$RS")

raw_stream() { # name hex [rate]
  local rate=""
  [ -n "${3:-}" ] && rate="rate $3"
  cli packet-generator new "name $1 limit 0 $rate node ethernet-input source pg0 size $((${#2} / 2))-$((${#2} / 2)) data { hex 0x$2 }"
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
  cli show errors | grep -E "bng-srg" | sed 's/^/    /' || true
}

measure() { # label hex paced-rate nodes...
  local label=$1 hex=$2 paced=$3; shift 3
  echo "--- $label, paced ${paced}pps"
  raw_stream "$label-paced" "$hex" "$paced"
  cli packet-generator enable
  sample "$@"
  cli packet-generator disable
  cli packet-generator delete "$label-paced"
  echo "--- $label, saturated"
  raw_stream "$label-sat" "$hex" ""
  cli packet-generator enable
  sample "$@"
  cli packet-generator disable
  cli packet-generator delete "$label-sat"
}

show_once() { # label hex
  echo "--- $1"
  cli clear errors
  raw_stream once "$2" 10
  cli packet-generator enable
  sleep 2
  cli packet-generator disable
  cli packet-generator delete once
  cli show errors | grep -E "bng-srg" | sed 's/^/    /' || true
}

echo "===== bng_srg ND Clocks/Packet"
measure ns-gateway "$NS_GW" 50000 bng-srg-nd ip6-input ip6-mfib-forward-lookup ip6-mfib-forward-rpf ip6-local pg0-output
measure ns-other "$NS_OTHER" 50000 bng-srg-nd
measure ra-guard "$RA_ROGUE" 50000 bng-srg-nd
cli show memory main-heap | head -3

echo "===== shows"
show_once "a DAD NS from :: for the gateway is answered to all-nodes" "$DAD"
cli bng srg state g1 backup
show_once "the same NS with the group backup is dropped and counted" "$NS_GW"
cli bng srg state g1 active
show_once "an RS is handed to the RA sender and answered after the delay" "$RS"
cli show bng srg ra
echo "--- a listener starts the unsolicited RAs (interval 10)"
cli bng srg ra-listener pg0 mac 02:a0:00:00:00:01 ll fe80::a0:ff:fe00:1
sleep 12
cli show bng srg ra
cli show bng srg
cli bng srg ra pg0 del
cli show bng srg ra
cli bng srg group g1 del
cli show bng srg
