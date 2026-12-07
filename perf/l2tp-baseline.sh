#!/bin/bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# Runs INSIDE the builder container: the bng_l2tp Clocks/Packet rows
# and byte checks over an IPv4 underlay (osvbng ADR 0079 point 16; the
# topology, the tunnels and the sessions are l2tp-lib.sh's). Rows, each
# paced and saturated, 300 octet frames:
#
#   pppoe-decap4, -decap6, -encap4, -encap6
#                 bng_pppoe's own rows on this build, the base every
#                 bng_l2tp row is a rise over
#   lns-decap4, lns-decap6
#                 a terminated session's data from the peer into pg1:
#                 bng-l2tp-input4 to ip4-input and ip6-input
#   lns-encap4 and lns-encap6, each -checksum-off, -checksum-node and
#   -checksum-port
#                 a routed packet to a subscriber into pg2:
#                 bng-l2tp-encap4 and bng-l2tp-encap6 with the UDP
#                 checksum disabled, computed in the node, and left to
#                 the port
#   bridge-up-checksum-off, -checksum-node
#                 a handed-off PPPoE session's frame into pg0:
#                 bng-pppoe-input and bng-l2tp-bridge-encap
#   bridge-down   the peer's data for a bridged session into pg1:
#                 bng-l2tp-input4 and bng-pppoe-bridge-encap
#   lns-decap6-link-local
#                 an inner packet from a link-local source that is not
#                 a Router Solicitation: what the test for one costs
#   lns-rs        a Router Solicitation flood from one session, 100
#                 octet frames: bng-l2tp-input4 to bng-srg-l2tp-rs,
#                 where all but one a second end at the session's
#                 intake limit
#
# With WORKERS=N (N at least 2) two more read the per-thread runtimes:
# lns-decap4-handoff and lns-encap4-handoff, a policed session with
# every worker sending.
#
# Then the byte checks: the outer IPv4 and UDP headers and the data
# header of what each transmit node writes, the checksum on and off,
# the DSCP, Ns on a session that sequences and on a bridged one as the
# LNS turns it on and off, every header shape the input must take and
# the ones it must drop, the control filter with its two rate limits,
# a terminated session's Router Advertisement (bng_srg's, sent through
# bng-l2tp-cp-encap), a Router Solicitation inside a session (answered,
# discarded by rfc4861 6.1.1, limited per session, unanswered while the
# group is backup), the offloaded echo, and an outer packet over the
# path MTU with DF clear (fragmented) and set (dropped).

UNDERLAY=4
source "$(dirname "$0")/l2tp-lib.sh"

echo "===== bng_l2tp Clocks/Packet, IPv4 underlay (workers $WORKERS)"
l2tp_rows
l2tp_handoff_rows
l2tp_checks

echo "===== an outer packet over the path MTU (osvbng ADR 0079 point 11)"
cli set interface mtu packet 1500 pg1
cli set interface mtu packet 1500 pg2
echo "--- DF clear: a 1500 octet packet for the subscriber leaves as two fragments, counted on the tunnel"
echo "    expect: flags+offset 0x2000 on the first (more fragments), an offset on the second, one id on both"
T_BIG=$(tunnel local $LOCAL_A peer $PEER_A id 113 peer-id 213 peer-port 1701)
cli bng_l2tp session tunnel "$T_BIG" id 1 peer-id 2 client-ip 10.9.8.10 mtu 1500 >/dev/null
SIZE=1514 DST4=10.9.8.10 capture pg1 to4_stream
explain "$(frame 0)"
explain "$(frame 1)"
cli show bng_l2tp tunnels | grep -A3 -E "^\[$T_BIG\]" | sed 's/^/    /'
echo "--- DF set on the tunnel: the same packet is dropped and counted"
tunnel local $LOCAL_A peer $PEER_A id 113 peer-id 213 peer-port 1701 df >/dev/null
big() { SIZE=1514 DST4=10.9.8.10 to4_stream "$@"; }
show_counters "dropped, outer packet over the path MTU with DF" big
cli show bng_l2tp tunnels | grep -A3 -E "^\[$T_BIG\]" | sed 's/^/    /'

l2tp_teardown
