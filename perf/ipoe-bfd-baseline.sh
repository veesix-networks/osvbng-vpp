#!/bin/bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0
#
# Runs INSIDE the builder container: what bng_ipoe's BFD (osvbng ADR
# 0109) costs with every session Up at one second. SESSIONS_MANY
# subscribers (10,000 unless set) on pg0, each with a BFD session, in
# one group; the gateways are three pcap files replayed by VPP's packet
# generator, one packet a session each: Down, to be answered with Init;
# Init, to come Up; and Up, replayed for ever at one packet a session a
# second, which is the steady state. Scenarios:
#
#   establish   every session brought Up inside a few seconds: the
#               state machine and the answers on the main thread
#   steady      every session Up, hearing and sending once a second:
#               the receiving nodes, which absorb, and the main
#               thread's process node and transmit path, with the share
#               of one core they take
#   switchover  the group marked backup, then active again under the
#               same stream: every session resumed
#
# Release build only. The rig runs the main thread alone, so the
# receiving side's clocks are read per packet and the main thread's
# share is the process node's and the output nodes' together. It
# measures and shows and asserts nothing.

set -euo pipefail

B=/work/vpp/build-root/build-vpp-native/vpp
export LD_LIBRARY_PATH=$B/lib/x86_64-linux-gnu
mkdir -p /run/vpp

MEASURE_SECONDS=${MEASURE_SECONDS:-10}
SESSIONS=${SESSIONS_MANY:-10000}

cat > /tmp/perf-startup.conf <<CONF
unix { nodaemon log /tmp/vpp.log cli-listen /run/vpp/cli.sock gid 0 }
socksvr { socket-name /run/vpp/api.sock }
cpu { main-core 0 }
memory { main-heap-size 2G }
statseg { size 256M }
buffers { buffers-per-numa 131072 }
plugins {
  path $B/lib/x86_64-linux-gnu/vpp_plugins
  plugin dpdk_plugin.so { disable }
  plugin bng_ipoe_plugin.so { enable }
}
bng_ipoe { max-sessions 262144 }
CONF

$B/bin/vpp -c /tmp/perf-startup.conf &
until $B/bin/vppctl -s /run/vpp/cli.sock show version >/dev/null 2>&1; do sleep 1; done
cli() { $B/bin/vppctl -s /run/vpp/cli.sock "$@"; }

cli create packet-generator interface pg0
cli set interface state pg0 up
cli set interface ip address pg0 10.0.0.1/8
cli bng_ipoe interface pg0 enable
MAC0=$(cli show hardware-interfaces pg0 | grep -oE "([0-9a-f]{2}:){5}[0-9a-f]{2}" | head -1)

# Session i: 10.(1 + i / 62500).(i / 250 % 250).(1 + i % 250), its MAC
# from i, local discriminator 100000 + i, the gateway's 1 + i.
python3 - "$SESSIONS" "$MAC0" <<'EOF'
import sys, struct
n, mac0 = int(sys.argv[1]), bytes.fromhex(sys.argv[2].replace(":", ""))
def csum(data):
    s = sum(int.from_bytes(data[i:i+2], "big") for i in range(0, len(data), 2))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff
def addr(i): return bytes([10, 1 + i // 62500, i // 250 % 250, 1 + i % 250])
def mac(i): return bytes([2, 0xb0]) + i.to_bytes(4, "big")
def frame(i, sta, your):
    bfd = (bytes([0x20, sta << 6, 3, 24]) + (1 + i).to_bytes(4, "big") + your.to_bytes(4, "big")
           + (1000000).to_bytes(4, "big") * 2 + bytes(4))
    udp = (49152 + i % 16384).to_bytes(2, "big") + (3784).to_bytes(2, "big") + (32).to_bytes(2, "big") + bytes(2) + bfd
    ip = bytearray(bytes([0x45, 0, 0, 52, 0, 0, 0x40, 0, 255, 17, 0, 0]) + addr(i) + bytes([10, 0, 0, 1]))
    ip[10:12] = csum(bytes(ip)).to_bytes(2, "big")
    return mac0 + mac(i) + b"\x08\x00" + bytes(ip) + udp
def pcap(name, sta, with_your):
    with open(name, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i in range(n):
            p = frame(i, sta, 100000 + i if with_your else 0)
            f.write(struct.pack("<IIII", 0, i, len(p), len(p)) + p)
pcap("/tmp/bfd-down.pcap", 1, False)
pcap("/tmp/bfd-init.pcap", 2, True)
pcap("/tmp/bfd-up.pcap", 3, True)
with open("/tmp/sessions.cli", "w") as f:
    for i in range(n):
        f.write("bng_ipoe session interface pg0 client-ip %s client-mac %s local-mac 02:00:5e:00:01:01 "
                "group g1 bfd %d 10.0.0.1\n" % (".".join(map(str, addr(i))), mac(i).hex(":"), 100000 + i))
EOF
cli exec /tmp/sessions.cli >/dev/null
cli show bng_ipoe sessions summary
cli show bng_ipoe groups

# The clock the runtime's figures are in, as VPP measured it.
HZ=$(cli show clock verbose | grep -oE "clocks/sec [0-9.]+" | grep -oE "[0-9.]+$" | head -1)
echo "clocks a second: $HZ"

# Never the session list: printing 100,000 sessions holds the main
# thread past a Detection Time, and every session it prints goes Down.
states() { cli show bng_ipoe groups | grep -oE "[0-9]+ sessions, [0-9]+ up" | sed 's/^/    /'; }
counters() {
  cli show errors | grep -E "bng-ipoe" | sed 's/^/    /' || true
  cli show bng_ipoe groups | grep "^bfd:" | sed 's/^/    /'
  cli show interface pg0 | grep -E "tx packets" | sed 's/^/    /' || true
}
# A process node's state is two words, so the columns are read from the
# right: calls, vectors, suspends, clocks, vectors/call. The clocks are
# a packet's for a node and a wake's for a process (its calls are its
# suspends), and the share is of one core over the seconds measured.
runtime() { # seconds nodes...
  local secs=$1; shift
  printf '%-22s %12s %12s %12s %10s\n' node calls vectors clocks core
  for node in "$@"; do
    cli show runtime | awk -v n="$node" -v hz="$HZ" -v s="$secs" \
      '$1==n { c = $(NF-4); v = $(NF-3); w = $(NF-2); k = $(NF-1);
               if (v == 0) c = w;
               printf "%-22s %12s %12s %12s %9.2f%%\n", $1, c, v, k, 100 * k * (v > 0 ? v : c) / (hz * s) }'
  done
}

# Each file once, a second each, well inside the three seconds a
# session waits for its gateway's next packet. Nothing is shown inside
# the window: printing every session holds the main thread. The output
# nodes are left out of this one: between the two files no stream runs,
# the main thread sleeps in its file poll, and vlib charges that sleep
# to the first node it dispatches afterwards, which is interface-output
# whenever the process has just sent (it read 8,000 clocks a packet
# here and 7.5 in the steady state, for the same frames).
echo "===== establish: $SESSIONS sessions from Down to Up"
cli clear runtime
cli clear errors
cli packet-generator new "name down limit $SESSIONS rate $SESSIONS node ethernet-input source pg0 pcap /tmp/bfd-down.pcap"
cli packet-generator enable
sleep 1.5
cli packet-generator delete down
cli packet-generator new "name init limit $SESSIONS rate $SESSIONS node ethernet-input source pg0 pcap /tmp/bfd-init.pcap"
cli packet-generator enable
sleep 1.5
cli packet-generator delete init
runtime 3 bng-ipoe-input bng-ipoe-bfd bng-ipoe-bfd-main bng-ipoe-bfd-process
# The steady stream starts at once, so no session is left without its
# gateway for a Detection Time. A pcap stream with no limit plays its
# file once; this one plays it for as long as the rig runs.
cli packet-generator new "name up limit 2000000000 rate $SESSIONS node ethernet-input source pg0 pcap /tmp/bfd-up.pcap"
cli packet-generator enable
counters
states

echo "===== steady: $SESSIONS sessions Up, one packet each way a second, $MEASURE_SECONDS s"
sleep 5
cli clear runtime
cli clear errors
cli clear interfaces
sleep "$MEASURE_SECONDS"
runtime "$MEASURE_SECONDS" bng-ipoe-input bng-ipoe-bfd bng-ipoe-bfd-main bng-ipoe-bfd-process interface-output pg0-output
counters
states
cli show memory main-heap | head -3

echo "===== switchover: the group backup for a second, then active again"
cli clear errors
cli bng_ipoe group g1 backup
sleep 1
cli bng_ipoe group g1 active
cli clear runtime
sleep 3
runtime 3 bng-ipoe-bfd bng-ipoe-bfd-main bng-ipoe-bfd-process interface-output
counters
states
cli packet-generator disable
cli packet-generator delete up

echo "===== the gateways go quiet: every session Down after its Detection Time"
sleep 5
states
counters
