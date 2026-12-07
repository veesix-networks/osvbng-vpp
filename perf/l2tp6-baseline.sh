#!/bin/bash
# Copyright 2026 The osvbng Authors
# SPDX-License-Identifier: Apache-2.0

# Runs INSIDE the builder container: the bng_l2tp Clocks/Packet rows
# and byte checks over an IPv6 underlay (osvbng ADR 0079 points 9 to 11
# and 16; the topology is l2tp-lib.sh's, with the tunnels' addresses in
# 2001:db8:a::/64 and 2001:db8:b::/64). The rows are l2tp-baseline.sh's
# without the checksum-off ones: over IPv6 the UDP checksum is always
# computed (rfc8200 8.1) and the tunnel's flag has no say, so the
# tunnel that disables it is measured as the one that does not. The
# Router Solicitation of the lns-rs row is 120 octets here.
#
# The byte checks add what only this underlay has: the checksum over
# the IPv6 pseudo-header on data and control, never zero; a received
# zero checksum dropped and counted; one flow label on every data
# packet of a session, another on another session's, a third on the
# tunnel's control; and an outer packet over the path MTU leaving as
# fragments with a Fragment header, made by us as the source.

UNDERLAY=6
source "$(dirname "$0")/l2tp-lib.sh"

echo "===== bng_l2tp Clocks/Packet, IPv6 underlay (workers $WORKERS)"
l2tp_rows
l2tp_handoff_rows
l2tp_checks

echo "===== byte checks: only over IPv6"
echo "--- the flow label (rfc6437 section 3, rfc6438 section 3): one value per session, another for another session"
DST4=10.9.0.10 capture pg1 to4_stream
A0=$(f "$(frame 0)" 14 4); A1=$(f "$(frame 1)" 14 4)
DST4=10.9.1.10 capture pg1 to4_stream
B0=$(f "$(frame 0)" 14 4)
echo "    session on tunnel 100: first word 0x$A0 then 0x$A1; session on tunnel 101: 0x$B0"
echo "    expect: the first two equal, the third different, none with a zero label"
echo "--- the data checksum flag has no say: the tunnel that disables it still sends one that verifies"
explain "$(frame 0)"
echo "--- a zero UDP checksum is dropped and counted (rfc8200 8.1)"
zero() { raw_stream "$1" pg1 "$(from_peer 0002 101 1 "ff030021$(inner4 0a09010a 0a020002 100)" 1701 zero)" "${2:-}" "${3:-}" "${4:-}"; }
show_counters "dropped, zero UDP checksum over IPv6" zero

echo "===== an outer packet over the path MTU (osvbng ADR 0079 point 11)"
cli set interface mtu packet 1500 pg1
cli set interface mtu packet 1500 pg2
echo "--- a 1500 octet packet for the subscriber leaves as fragments with a Fragment header, counted on the tunnel"
echo "    expect: next header 44, a Fragment header whose next header is 17, one id on both"
T_BIG=$(tunnel local $LOCAL_A peer $PEER_A id 113 peer-id 213 peer-port 1701)
cli bng_l2tp session tunnel "$T_BIG" id 1 peer-id 2 client-ip 10.9.8.10 mtu 1500 >/dev/null
SIZE=1514 DST4=10.9.8.10 capture pg1 to4_stream
explain "$(frame 0)"
explain "$(frame 1)"
cli show bng_l2tp tunnels | grep -A3 -E "^\[$T_BIG\]" | sed 's/^/    /'

l2tp_teardown
