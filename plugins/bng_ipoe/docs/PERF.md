# bng_ipoe Clocks/Packet baseline

Measured 2026-10-19 with `PERF_SCENARIO=ipoe-baseline.sh make
vpp-perf` (method and validity limits: perf/README.md). Release build,
VPP v26.06, containerized main thread on the dev workstation: numbers
are same-box relative, never absolute. This is the "before" for every
future change to this plugin; there is no earlier number because the
plugin is new (ADR 0036: written to ADR 0034's shape, not a port of
v0's interface-per-subscriber plugin).

| scenario | paced 50kpps (clk/pkt, vec 1) | saturated (clk/pkt, vec 256) |
| - | - | - |
| forward: bng-ipoe-input, IPv4 of a session with its MAC | 104 | 18.8 |
| spoofed: bng-ipoe-input, IPv4 from a source with no session, dropped | 95.1 | 10.7 |
| wrong-mac: bng-ipoe-input, the session's source from another MAC, dropped | 93.4 | 15.5 |
| encap: bng-ipoe-encap4, IPv4 routed to the client | 108 | 16.7 |

Context nodes at saturation for scale, same runs: ethernet-input 6.37,
ip4-input 16.4, ip4-lookup 11.6, ip4-rewrite 12.5 (the core side of the
forward path), pg1-output 2.92; on the encap path ip4-lookup 12.5,
ip4-input 10.6, pg0-output 2.63.

Reading it:

- The forward number is the bihash lookup, the session line load for
  the MAC compare, the per-session counter and the feature-next, at
  300 byte frames. The no-session drop is the lookup alone; the
  wrong-MAC drop adds the session line, which is what the difference
  between the two says a line load costs.
- The encap number is the session line and the MTU vector loads, the
  TTL and MTU checks, the 14 byte rewrite copy and the counter; the
  DPO resolution itself is in ip4-lookup's number, where a normal
  adjacency would also be. It sits beside bng-pppoe-encap4's 17.8 and
  ip4-rewrite's 12.5, which is the node it replaces for these packets.
- Memory: main heap flat across the scenarios (252.52m populated of
  512m before and after); nothing on either path allocates.
- The shows after the numbers are what the rig proves functionally
  (it asserts nothing; the osvbng lab's Robot suites do): a frame from
  0.0.0.0 passes the filter, 1800 byte packets without DF are
  fragmented at the circuit's 1500 byte MTU and every fragment
  encapsulated (200 encapsulated for 100 sent), the same with DF draws
  ICMP fragmentation needed.

## The IPv6 half (ADR 0042)

Measured 2026-10-24 with `PERF_SCENARIO=ipoe6-baseline.sh make
vpp-perf`, the same box and build class as above, one dual-stack
session (the /128 2001:db8:1::10 and the delegated prefix
2001:db8:100::/56) on pg0. The "before" for every future change to the
IPv6 nodes.

| scenario | paced 50kpps (clk/pkt, vec 1) | saturated (clk/pkt, vec 256) |
| - | - | - |
| forward6: bng-ipoe-input6, IPv6 from the session's /128 with its MAC | 134 | 32.3 |
| forward6-pd: bng-ipoe-input6, the same from an address in the delegated prefix | 145 | 43.4 |
| spoofed6: bng-ipoe-input6, IPv6 from a source with no session, dropped | 105 | 27.5 |
| encap6: bng-ipoe-encap6, IPv6 routed to the client | 111 | 17.6 |

Context nodes at saturation, same runs: ethernet-input 6.2, ip6-input
11.9, ip6-lookup 18.9, ip6-rewrite 13.2 (the core side of the forward
path); on the encap path ip6-lookup 27.5, ip6-input 9.3.

Reading it:

- The forward number is the FIB source lookup (`ip6_fib_table_fwding_
  lookup`, one bihash probe per distinct prefix length in the table:
  /128, /56, /64 and the default here), the load balance and the
  session line for the MAC compare, the counter and the feature-next.
  It is 13 clocks over the IPv4 bihash node's 18.8, the price of
  admitting the delegated prefix at any length with no second table;
  the PD source pays one more probe than the /128 because the longer
  lengths are searched first. The spoofed drop is the lookup alone
  (the default route's DPO is not ours).
- The encap number sits beside the IPv4 node's 16.7 and
  ip6-rewrite's 13.2: the session line, the MTU vector, the hop limit
  check, the rewrite copy with the ethertype patched and the counter;
  no checksum to fix, no fragmentation branch.
- Memory: main heap flat across the scenarios (253.10m populated of
  512m before and after).
- The shows: a link-local source to a global destination is dropped
  and counted, a DAD NS from :: passes the filter, 1800 byte packets
  draw Packet Too Big (100 for 100 sent) and nothing is fragmented.

## The MSS clamp (ADR 0043)

Measured 2026-10-25 with `PERF_SCENARIO=ipoe-baseline.sh make vpp-perf`
and the IPv6 scenario, same box and method, the session programmed with
`mss 1460 1440` so every data packet takes the clamp's per-packet test.
Two runs of the IPv4 scenario, one of the IPv6; the saturated column is
the one to read. The SYN path itself is measured on bng_pppoe (its
PERF.md): the walk is the same header-only inline in both plugins.

| scenario | before (clk/pkt, vec 256) | after, run 1 | after, run 2 |
| - | - | - | - |
| forward: bng-ipoe-input, IPv4 UDP of a session | 18.8 | 21.2 | 21.0 |
| spoofed: bng-ipoe-input, dropped at the bihash miss | 10.7 | 12.2 | 12.2 |
| wrong-mac: bng-ipoe-input, dropped at the MAC compare | 15.5 | 17.1 | 17.0 |
| encap: bng-ipoe-encap4, IPv4 UDP to the client | 16.7 | 15.5 | 15.8 |
| forward6: bng-ipoe-input6, IPv6 from the /128 | 32.3 | 33.8 | - |
| forward6-pd: bng-ipoe-input6, IPv6 from the delegated prefix | 43.4 | 43.9 | - |
| spoofed6: bng-ipoe-input6, dropped at the lookup | 27.5 | 27.2 | - |
| encap6: bng-ipoe-encap6, IPv6 to the client | 17.6 | 16.9 | - |

Reading it:

- The IPv4 input paths read 1.5 to 2.4 clocks higher than the October
  19 baseline, the spoofed and wrong-MAC drops included, which leave
  before any mss field is read: the move is this build's layout, and
  the clamp's own per-packet cost is bounded by the difference between
  the forward move and the drops' move, under a clock. The IPv6 input
  moves are within a clock and a half; every encap path is flat or
  lower.
- `show bng_ipoe sessions` prints `mss 1460 1440` on the circuit line
  in both scenarios' shows.

## Policing (ADR 0060, api 1.5)

Measured 2026-11-17 with `PERF_SCENARIO=ipoe-qos-baseline.sh make
vpp-perf`, the same box and build class as above (release, VPP v26.06
with patch 0006, containerized), one session on pg0 re-added with each
shape: no policer, a two-rate policer far above the offered load (400
Gbit/s cir, 800 Gbit/s pir, 64 MB bursts: everything conforms), a
policer far below it (64 kbit/s: everything violates and drops). The
scenario's comments name the method; the hardware hosts' numbers are
the ones context/design/qos.md records against its budget, these are
the dev box's relative ones.

| scenario | paced 50kpps (clk/pkt, vec 1) | saturated (clk/pkt, vec 256) |
| - | - | - |
| forward: bng-ipoe-input, no policer | 164 | 23.8 |
| forward-policed: the same, metered on the owner, conforming | 161 | 37.0 |
| forward-dropped: the same, every packet violating, dropped | 158 | 34.6 |
| encap: bng-ipoe-encap4, no policer | 138 | 18.3 |
| encap-policed: metered on the owner, conforming | 150 | 27.7 |
| encap-dropped: every packet violating, dropped | 143 | 22.3 |

The handoff (`WORKERS=4`, the pg streams on every worker, the session
owned by thread 1, so three of four packets take the hop), saturated
and then paced at 2 Mpps per sender:

| scenario | thread | clk/pkt | vec/call |
| - | - | - | - |
| forward-handoff, saturated: the owner (its own stream and the handed-off) | 1 | 39.1 | 256 |
| forward-handoff, saturated: a sender (lookup, then the enqueue, 82 percent refused by a full queue) | 2 to 4 | 26.9 | 256 |
| encap-handoff, saturated: the owner | 1 | 29.7 | 256 |
| encap-handoff, saturated: a sender | 2 to 4 | 17.5 | 256 |
| forward-handoff, paced: the owner | 1 | 101 | 3.3 |
| forward-handoff, paced: a sender (every enqueue accepted) | 2 to 4 | 266 | 1.0 |
| encap-handoff, paced: the owner | 1 | 96.8 | 2.9 |
| encap-handoff, paced: a sender | 2 to 4 | 255 | 1.0 |

Reading it:

- The policer on its owner costs 13 clocks on the input path and 9.4
  on the encap path at saturation: `vnet_police_packet` on a hot
  line, the per-thread counter and the action branch, inside the 50
  the design doc budgets. The violate path is cheaper than the
  conforming one, since nothing after the verdict runs.
- A session without a policer on this build reads within a clock of
  the October baselines (23.8 against 23.6 on the same run's unpoliced
  session before the change was built, 18.3 flat): the compare of a
  field already loaded.
- The handoff at saturation: a sender pays 3 clocks over the unpoliced
  lookup to collect and enqueue (most of its enqueues refused, the
  queue of 64 frames full against three senders feeding one owner at
  line rate), and the owner's number is its full policed pass on
  every packet it receives, handed off or its own. Paced at vectors of
  1 the per-call costs dominate (266 on a sender against 161 for the
  policed single-thread path at the same vector), which is the cost
  of an accepted enqueue of one packet; the design doc's budget reads
  the saturated numbers, as perf/README.md says every regression
  signal does. The congestion drops are the rig's load, not a defect:
  an owner cannot drain three saturated senders on top of its own.
- `show bng_ipoe sessions` prints the owner thread and both policers
  with their counters; `show bng_qos policers` the pool.

## Shaping (ADR 0060 point 4, api 1.6)

Measured 2026-11-18 with the same scenario script, the session re-added
with a scheduler (DIFFSERV4, rfc8289's defaults) in three shapes: a rate,
burst and limit far above the load (400 Gbit/s, 64 MB, 64 MB: nothing
waits, nothing drops), a rate far below it with a one-frame limit (64
kbit/s, a 400 byte limit: every packet past the first is a limit drop in
the encap node), and 100 Mbit/s with a 1 MB limit under the saturating
load (the queue stands at the limit and CoDel's drop state shows). The
same run's unpoliced encap read 19.6 saturated and 140 paced.

| scenario | node | paced 50kpps (clk/pkt) | saturated (clk/pkt, vec 256) |
| - | - | - | - |
| encap-shaped: the enqueue after the rewrite | bng-ipoe-encap4 | 153 | 30.3 |
| encap-shaped: the dequeue, per packet sent | bng-qos-dequeue | see below | 23.2 |
| encap-shaped-dropped: the limit drop in the encap node | bng-ipoe-encap4 | 154 | 23.2 |
| encap-shaped-codel: the enqueue with the queue at its limit | bng-ipoe-encap4 | 164 | 23.1 |
| encap-shaped-idle: the owner's dequeue with nothing queued, per call | bng-qos-dequeue | 59.3 per call | - |

Reading it:

- The enqueue costs 10.7 clocks over the unpoliced encap at
  saturation: the class from the DSCP, the limit compare, the buffer
  metadata, the link written into the previous tail's header, the
  class's counters. The dequeue's 23.2 per packet is the ring walk,
  the refill, the class scan, rfc8289's dequeue with the sojourn, the
  send to interface-output and the two counters. Both inside the
  design doc's 60 and 90.
- A polling input node's clocks at low load are its calls: at 50 kpps
  the dequeue column reads 1.8e4 per packet because the node ran some
  twenty million times for 150 thousand packets. The idle row is the
  honest figure, 59 clocks per call with nothing queued, and that
  includes the dispatch's own timing bracket around every input node
  VPP polls; the node body is the load and the compare.
- The first run of the rig released a third of the 100 Mbit/s rate at
  50 kpps and the whole of it saturated: the bucket was kept in whole
  bytes and an idle owner's visit, a few hundred ticks apart, earned
  under a byte and rounded it away. The bucket is 32.32 fixed point
  since; the paced CoDel scenario now releases 38 kpps of 324 byte
  frames, which is 100 Mbit/s on the wire.
- CoDel drops 228 paced and 732 saturated against a 1 MB standing
  queue the limit holds full under a load a hundred times the rate;
  its control law widens no further than the limit lets the sojourn
  fall, which is the AQM's shape, not a defect. The lab's shaped
  profiles hold 64 KB per class.

## The DHCPv4 gate on a session's packet (2026-12-10)

bng-ipoe-input hands a session's own DHCPv4 client message (UDP 68 to
67) to the punt whatever its destination, so every packet of a session
passes a gate ahead of the forward: one compare for a packet that is
not UDP, and for UDP behind a header without options one load of both
ports. Measured with `PERF_SCENARIO=ipoe-baseline.sh make vpp-perf` on
the mlx5 lab host, the same box before and after, two runs each; the
rig's stream is UDP, the gate's dearer side. The absolute numbers are
that host's and not the table's above.

| scenario, saturated (clk/pkt, vec 256) | before | after |
| - | - | - |
| forward: IPv4 of a session with its MAC | 34.9, 34.9 | 36.4, 35.9 |
| spoofed: no session for the source, dropped | 34.7, 34.4 | 37.1, 37.0 |
| wrong-mac: the session's source from another MAC, dropped | 30.1, 30.4 | 28.8, 28.7 |

The two drop paths run no new code (the miss path's test is the one it
had; the wrong MAC is refused ahead of the gate) and moved 2 clocks
each way between builds, which is what a rebuild's layout does on this
rig. The forward path's 1.3 is inside that and in the direction the
gate predicts. A first version that ran the whole test on every UDP
packet (protocol, length, fragment, two port compares) measured 38.2
and 38.4 and was not kept.
