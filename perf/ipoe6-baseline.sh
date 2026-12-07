#!/bin/bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# Runs INSIDE the builder container: the bng_ipoe IPv6 Clocks/Packet
# scenarios (ADR 0042), with one dual-stack session programmed by CLI
# on pg0 (client 02:00:00:00:00:02 at 2001:db8:1::10 with the delegated
# prefix 2001:db8:100::/56) and pg1 as the core side. Scenarios:
#
#   forward6     IPv6 from the client's /128 into pg0: the FIB source
#                lookup, the MAC check and the per-session count on the
#                way to ip6-lookup
#   forward6-pd  the same from an address inside the delegated prefix
#   spoofed6     the same frames from a source with no session: the
#                anti-spoof drop
#   encap6       IPv6 to the client into pg1: ip6-lookup resolves the
#                host route to the DPO, bng-ipoe-encap6 builds the frame
#                toward pg0
#
# Then the shows: an oversized packet drawing Packet Too Big (never a
# fragment, rfc8200 5), a link-local source to a global destination
# dropped, a DAD-shaped NS from :: passed. Release build only; the rig
# measures and shows and asserts nothing (the osvbng lab's Robot suites
# are the proofs).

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
cli set interface ip address pg1 2001:db8::1/64
cli set interface ip address pg0 2001:db8:1::1/64
cli set interface mtu packet 1500 pg0
MAC0=$(cli show hardware-interfaces pg0 | grep -oE "([0-9a-f]{2}:){5}[0-9a-f]{2}" | head -1)
MAC1=$(cli show hardware-interfaces pg1 | grep -oE "([0-9a-f]{2}:){5}[0-9a-f]{2}" | head -1)
MAC0HEX=${MAC0//:/}

# The core host the client's packets are forwarded to, so the forward
# scenarios measure a transit path and not ip6-local's answer.
cli set ip neighbor pg1 2001:db8::2 02:00:00:00:00:03 static
cli bng_ipoe interface pg0 enable
cli bng_ipoe session interface pg0 client-ip6 2001:db8:1::10 delegated-prefix 2001:db8:100::/56 link-local fe80::1 client-mac 02:00:00:00:00:02 local-mac $MAC0 mss 1460 1440
cli show bng_ipoe sessions
cli show ip6 fib 2001:db8:1::10/128
cli show ip6 fib 2001:db8:100::/56

# The frames: IPv6 UDP from the client to the core host, 300 bytes
# (payload length 246 = 0xf6), the same from an address in the
# delegated prefix, from a source with no session, from a link-local
# source to the global destination, and a DAD-shaped NS from :: to a
# solicited-node group. UDP checksum zero is tolerated by nothing that
# matters on this path: ip6-input checks no L4 checksum.
PAYLOAD=$(printf '00%.0s' $(seq 1 238))
IP6HDR_FWD=6000000000f61140
SRC=20010db8000100000000000000000010
SRCPD=20010db8010000000000000000000001
SRCSPOOF=20010db8000100000000000000000020
SRCLL=fe800000000000000000000000000001
DST=20010db8000000000000000000000002
UDP=$(printf '%04x%04x%04x0000' 1000 2000 246)
DATA=${MAC0HEX}02000000000286dd${IP6HDR_FWD}${SRC}${DST}${UDP}$PAYLOAD
DATAPD=${MAC0HEX}02000000000286dd${IP6HDR_FWD}${SRCPD}${DST}${UDP}$PAYLOAD
SPOOF=${MAC0HEX}02000000000286dd${IP6HDR_FWD}${SRCSPOOF}${DST}${UDP}$PAYLOAD
LLOFF=${MAC0HEX}02000000000286dd${IP6HDR_FWD}${SRCLL}${DST}${UDP}$PAYLOAD
# NS for 2001:db8:1::1 from :: to ff02::1:ff00:1, hop limit 255, 24 bytes.
DAD=3333ff00000102000000000286dd6000000000183aff00000000000000000000000000000000ff0200000000000000000001ff00000187000000000000002001${PAYLOAD:0:0}0db8000100000000000000000001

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
forwardpd_stream() { raw_stream "$1" pg0 "$DATAPD" "$2"; }
spoof_stream() { raw_stream "$1" pg0 "$SPOOF" "$2"; }
encap_stream() {
  local rate=""
  [ -n "${2:-}" ] && rate="rate $2"
  cli packet-generator new "name $1 limit 0 $rate node ethernet-input source pg1 size 300-300 data { IP6: 02:00:00:00:00:03 -> $MAC1 UDP: 2001:db8::2 -> 2001:db8:1::10 UDP: 2000 -> 1000 incrementing 200 }"
}
big_stream() { # name
  cli packet-generator new "name $1 limit 100 rate 50 node ethernet-input source pg1 size 1800-1800 data { IP6: 02:00:00:00:00:03 -> $MAC1 UDP: 2001:db8::2 -> 2001:db8:1::10 UDP: 2000 -> 1000 incrementing 1700 }"
}

echo "===== bng_ipoe IPv6 Clocks/Packet"
measure forward6 forward_stream 50000 bng-ipoe-input6 ethernet-input ip6-input ip6-lookup ip6-rewrite pg1-output
measure forward6-pd forwardpd_stream 50000 bng-ipoe-input6
measure spoofed6 spoof_stream 50000 bng-ipoe-input6
measure encap6 encap_stream 50000 bng-ipoe-encap6 ip6-lookup ip6-input pg0-output
cli show memory main-heap | head -3

echo "===== shows"
echo "--- a link-local source to a global destination is dropped"
cli clear errors
raw_stream lloff pg0 "$LLOFF" 10
cli packet-generator enable
sleep 2
cli packet-generator disable
cli packet-generator delete lloff
cli show errors | grep -E "bng-ipoe" | sed 's/^/    /' || true
echo "--- a DAD NS from :: passes the filter"
cli clear errors
raw_stream dad pg0 "$DAD" 10
cli packet-generator enable
sleep 2
cli packet-generator disable
cli packet-generator delete dad
cli show errors | grep -E "bng-ipoe" | sed 's/^/    /' || true
echo "--- 1800 byte packets draw Packet Too Big, never a fragment"
cli clear errors
big_stream big
cli packet-generator enable
sleep 3
cli packet-generator disable
cli packet-generator delete big
cli show errors | grep -E "bng-ipoe|icmp6|frag" | sed 's/^/    /' || true
cli show bng_ipoe sessions
cli bng_ipoe session del interface pg0 client-ip6 2001:db8:1::10 delegated-prefix 2001:db8:100::/56
cli bng_ipoe interface pg0 disable
cli show bng_ipoe sessions
cli show bng_ipoe interfaces
