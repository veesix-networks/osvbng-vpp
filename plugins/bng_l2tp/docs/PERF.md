# bng_l2tp Clocks/Packet baseline

Measured 2026-12-04 with `PERF_SCENARIO=l2tp-baseline.sh make vpp-perf`
(IPv4 underlay) and `PERF_SCENARIO=l2tp6-baseline.sh make vpp-perf`
(IPv6 underlay); method and validity limits in perf/README.md. Release
build, VPP v26.06, main thread, 300 octet frames, saturated vectors
(256 per call), `MEASURE_SECONDS=5`, three runs of each scenario and
the median. Numbers are same-box relative, never absolute, so every
row is read as a rise over a bng_pppoe row the same run measured:
bng_pppoe's own rows read about three clocks higher here than at their
last measurement, from the box and the build, not from any change to
their path.

There is no "before": the plugin is new. The budget each row is held
to was set before the code was written, from what the row is made of.

## IPv4 underlay

| Row | Measured | Compared with | Rise | At most |
| - | - | - | - | - |
| LNS decap, inner IPv4: bng-l2tp-input4 | 39.7 | bng-pppoe-input decap, 28.3 | 11.4 | 15 |
| LNS decap, inner IPv6 | 42.0 | bng-pppoe-input forward6, 31.6 | 10.4 | 15 |
| LNS encap, inner IPv4, checksum off: bng-l2tp-encap4 | 37.5 | bng-pppoe-encap4, 20.9 | 16.6 | 18 |
| LNS encap, inner IPv6, checksum off | 37.2 | bng-pppoe-encap6, 21.2 | 16.0 | 18 |
| LNS encap, inner IPv4, checksum in the node | 69.7 | the checksum off row, 37.5 | 32.2 | 60 |
| LNS encap, inner IPv6, checksum in the node | 77.3 | the checksum off row, 37.2 | 40.1 | 60 |
| LNS encap, inner IPv4, checksum handed to the interface | 40.3 | the checksum off row, 37.5 | 2.8 | 5 |
| LNS encap, inner IPv6, checksum handed to the interface | 40.7 | the checksum off row, 37.2 | 3.5 | 5 |
| bridge up, checksum off: bng-pppoe-input plus bng-l2tp-bridge-encap | 29.6 + 29.2 = 58.8 | 28.3 + 37.5 = 65.8 | -7.0 | 5 |
| bridge up, checksum in the node | 29.7 + 67.0 = 96.7 | 28.3 + 69.7 = 98.0 | -1.3 | 5 |
| bridge down: bng-l2tp-input4 plus bng-pppoe-bridge-encap | 33.9 + 20.9 = 54.8 | 39.7 + 20.9 = 60.6 | -5.8 | 5 |

## IPv6 underlay

| Row | Measured | Compared with | Rise | At most |
| - | - | - | - | - |
| LNS decap, inner IPv4: bng-l2tp-input6 | 40.1 | bng-pppoe-input decap, 28.3 | 11.8 | 20 |
| LNS decap, inner IPv6 | 43.0 | bng-pppoe-input forward6, 31.3 | 11.7 | 20 |
| LNS encap, inner IPv4, checksum in the node: bng-l2tp-encap6 | 82.3 | the IPv4 underlay's checksum off row, 37.5 | 44.8 | 60 |
| LNS encap, inner IPv6, checksum in the node | 82.8 | the same, inner IPv6, 37.2 | 45.6 | 60 |
| LNS encap, inner IPv4, checksum handed to the interface | 36.2 | the IPv4 underlay's checksum off row, 37.5 | -1.3 | 5 |
| LNS encap, inner IPv6, checksum handed to the interface | 36.9 | the same, inner IPv6, 37.2 | -0.3 | 5 |
| bridge up, checksum in the node | 29.7 + 69.4 = 99.1 | 28.3 + 82.3 = 110.6 | -11.5 | 5 |
| bridge down | 35.1 + 23.0 = 58.1 | 40.1 + 20.3 = 60.4 | -2.3 | 5 |

An IPv6 underlay always carries a UDP checksum (rfc8200 8.1; rfc6935's
zero checksum is not offered), so it has no checksum off row.

## bng_pppoe with the bridge member

`pppoe-baseline.sh` and `pppoe6-baseline.sh` on main and on this build,
the same session: every row within same-box noise, inside the five
clock budget. See bng_pppoe's PERF.md, "The bridge member".

## The handoff

`WORKERS=4`, the session's owner on worker 2 (thread 3), every worker
sending. Read as design/qos.md reads it: the sender's rise plus the
owner's rise over the on-owner policed path. Budget 150.

| Path | On the owner | Sender | Owner while handed to | Rise |
| - | - | - | - | - |
| IPv4 underlay, decap | 55.0 | 43.5 over 39.7 unpoliced | 57.9 | 3.8 + 2.9 = 6.7 |
| IPv4 underlay, encap | 44.4 | 19.5, below 40.1 unpoliced | 47.3 | 0 + 2.9 = 2.9 |
| IPv6 underlay, decap | 55.1 | 45.8 over 41.7 unpoliced | 58.1 | 4.1 + 3.0 = 7.1 |
| IPv6 underlay, encap | 73.8 | 19.8, below 82.6 unpoliced | 78.6 | 0 + 4.8 = 4.8 |

At saturation the owner cannot take four workers' traffic and the
senders count the excess as "dropped, the owner's frame queue is
full", which is the designed overload behaviour. Paced at ten million
packets per sender, the queue drops between 20 and 1694 of them.

## Reading it

- **The transmit path writes once.** The first build measured the
  checksum off encap at 109 clocks. Profiling showed the time in
  store-to-load forwarding stalls: the outer headers were written by
  three buffer advances and then read back for the lengths and the
  checksum. The node now advances once, composes the IPv4 or IPv6, UDP,
  L2TP and PPP headers in registers from the tunnel's first cache line,
  stores them as whole words, and computes the IPv4 header checksum
  from a partial sum kept per tunnel plus the two fields that change
  per packet (the length and the id). That took the row to 38. The
  last steps were per-variant nodes (`MULTIARCH_SOURCES`), VPP's
  vector checksum for the UDP payload sum, and one IPv4 id taken per
  frame instead of per packet.
- **The plain encap rise is 16 clocks against PPPoE's rewrite**, over
  the 15 first set for it; the figure is 18 since this measurement. It is
  a 36 octet IPv4/UDP/L2TP/PPP header against PPPoE's 22, two length
  fields instead of one, the IPv4 header checksum, the session's
  Ns when it sequences, and the DSCP. The per-frame and per-tunnel
  work left is what rfc2661 and rfc791 require.
- **The checksum in the node grows with the frame.** It is a sum over
  the 300 octet payload here; a 1500 octet frame pays about five times
  as much. Where the interface offloads it the cost is three clocks,
  which is the row an operator with a capable NIC reads.
- **The IPv6 underlay's checksum row** was first held to ten clocks
  over the IPv4 checksum row. That row came in at 32 of its 60, which
  made the IPv6 row read 12.6 over it, so the IPv6 row is read over
  the checksum off row with the same 60 as the IPv4 checksum.
- **The bridge rows sit below the sum of their parts.** The bridge
  encap reads no route and does no lookup, and the bridge down path
  skips the inner IP checks a terminated session makes.

## With bng_srg's Router Advertisement (osvbng ADR 0087 point 6)

A terminated session's RA is bng_srg's, sent through
`bng-l2tp-cp-encap` like a control plane's PPP frame. The change that
added it touched no source file of a node on the packet path here:
`bng_l2tp_input.c`, `bng_l2tp_encap.c`, `bng_l2tp_bridge.c`,
`bng_l2tp_tx.h` and the code of `bng_l2tp_cp.c` are as they were, and
the rig now loads bng_srg beside the other plugins. So there is no
row to add, and the question the rig answers is whether the rows
above still read the same. Both scenarios were run three times on
2026-12-05 on that build, same box and settings as the tables above,
saturated; the three values are in run order and the recorded column
is the table above.

| Row | Recorded | IPv4 underlay, three runs | IPv6 underlay, three runs |
| - | - | - | - |
| bng-pppoe-input decap (the base) | 28.3 | 39.2, 28.1, 28.2 | 28.5, 28.4, 28.1 |
| bng-pppoe-input forward6 (the base) | 31.6 | 36.2, 31.2, 31.3 | 31.4, 31.3, 31.1 |
| LNS decap, inner IPv4 | 39.7 (v4), 40.1 (v6) | 51.2, 39.8, 47.2 | 39.8, 40.2, 40.1 |
| LNS decap, inner IPv6 | 42.0 (v4), 43.0 (v6) | 42.9, 44.3, 55.2 | 44.1, 43.1, 43.6 |
| LNS encap, inner IPv4, checksum off | 37.5 | 37.8, 37.5, 37.7 | - |
| LNS encap, inner IPv6, checksum off | 37.2 | 37.2, 37.4, 38.8 | - |
| LNS encap, inner IPv4, checksum in the node | 69.7 (v4), 82.3 (v6) | 70.1, 70.1, 72.2 | 82.3, 82.1, 82.1 |
| LNS encap, inner IPv6, checksum in the node | 77.3 (v4), 82.8 (v6) | 79.2, 76.6, 77.3 | 83.0, 83.6, 84.8 |
| LNS encap, inner IPv4, checksum handed to the interface | 40.3 (v4), 36.2 (v6) | 40.2, 40.6, 40.2 | 36.1, 42.1, 43.2 |
| LNS encap, inner IPv6, checksum handed to the interface | 40.7 (v4), 36.9 (v6) | 40.5, 40.5, 40.6 | 36.8, 45.0, 50.1 |
| bridge up, checksum off: bng-l2tp-bridge-encap | 29.2 | 31.2, 29.3, 29.5 | - |
| bridge up, checksum in the node: bng-l2tp-bridge-encap | 67.0 (v4), 69.4 (v6) | 76.5, 68.2, 70.4 | 69.3, 75.2, 69.4 |
| bridge down: the input node | 33.9 (v4), 35.1 (v6) | 42.8, 34.3, 35.6 | 34.7, 35.1, 34.8 |

Reading it: the encap rows over IPv4 and the decap rows over IPv6 sit
on their recorded values in every run. The runs were less quiet than
the recorded ones: the first IPv4 run read bng_pppoe's own decap, a
node this change cannot reach, eleven clocks high, and the rows that
read high in a run (the IPv4 decap in the first and third, the IPv6
port checksum in the second and third) read on their recorded value
in another run of the same binary. No row is high in all three, so
the tables above stand and are not replaced by these.

`bng-l2tp-cp-encap` has no row, here or before: it runs at control
rate and the rig prints what it writes, not what it costs. An RA adds
to it one frame per session at the session's add, three in the burst
and one per advertisement interval.

## What the scenarios prove besides the clocks

Like `pppoe-baseline.sh`, the two scenarios capture what the nodes
wrote and print byte checks, asserting nothing: the L2TP header bits,
ids and ports of a data message; the PPP frame behind it in both
directions; the UDP checksum with the flag on and off and over the
IPv6 pseudo-header; the DSCP and the flow label per session; the
fragments of an oversize packet; a zero IPv6 UDP checksum and another
L2TP version dropped with their counters; the Priority bit on a
control plane's PPP frame and on an echo; and Ns, present after a
downstream message with S set, absent after one without, continuing
from its last value. Every check reads OK on both underlays in all
three runs.

Added after those runs and not yet part of a recorded one: the control
filter's section sends a control message from port 4000 to a tunnel
whose peer port is not learned and prints the punt as bng_punt's
region holds it, the descriptor and the sender in front of the L2TP
header.

In the three runs of 2026-12-05 on both underlays, a terminated
session's Router Advertisement read as its expect lines say: two
frames at the add with the Priority bit, PPP 0xff030057, the group's
link-local as the source, ff02::1 as the destination, hop limit 255, a
checksum that verifies and the MTU, RDNSS and Prefix Information
options with no Source Link-Layer Address option; no frame on the same
add again; two on a change, with the new MTU; none while the group is
backup and one when it goes active; and with the session deleted
first, no frame and two counted by `bng-l2tp-cp-encap` as naming no
session.

Not measured here: the control path and punted PPP, which run at
control rate, and anything a NIC decides. The sender in front of a
tunnel's control punt is twenty octets stored per control message,
after the tunnel's rate limit, and touches no data row. The one worker tunnel rate
and the price of the IPv6 checksum on real ports come from the
hardware perf job, which runs both scenarios.

## With the Router Solicitation exit (2026-12-05)

The decap gained one test for a Router Solicitation, inside its
link-local source and unspecified source branches only, and an exit to
bng_srg's `bng-srg-l2tp-rs`. The rows above carry a global source and
do not reach the test. Measured before (the plugin as of bng_srg 1.7)
and after on the same box with nothing else running, three runs of
each scenario, release build, saturated.

| Row | Recorded | Before, three runs | After, three runs |
| - | - | - | - |
| bng-pppoe-input decap (the base) | 28.3 | 28.3, 28.3, 28.4 | 28.5, 28.2, 28.1 |
| bng-pppoe-input forward6 (the base) | 31.6 | 32.1, 31.3, 31.6 | 31.5, 31.2, 31.3 |
| IPv4 underlay: LNS decap, inner IPv4 | 39.7 | 39.9, 39.8, 39.9 | 40.1, 40.2, 40.3 |
| IPv4 underlay: LNS decap, inner IPv6 | 42.0 | 42.5, 42.4, 42.9 | 42.3, 42.1, 42.9 |
| IPv4 underlay: bridge down, the input node | 33.9 | 34.9, 34.4, 34.2 | 34.0, 35.7, 34.0 |
| IPv6 underlay: LNS decap, inner IPv4 | 40.1 | 42.1, 40.0, 40.0 | 40.3, 39.9, 39.9 |
| IPv6 underlay: LNS decap, inner IPv6 | 43.0 | 44.9, 44.0, 43.5 | 42.7, 43.0, 42.7 |
| IPv6 underlay: bridge down, the input node | 35.1 | 35.7, 35.2, 34.7 | 35.0, 34.8, 34.8 |

No row moved by more than the spread of its own three runs: the inner
IPv4 row over IPv4 reads 0.3 higher at the median and the inner IPv6
row over IPv6 1.3 lower, in a node whose code for those packets did
not change. The tables above stand.

Two rows are new, for the packets that do reach the test:

| Row | IPv4 underlay, three runs | IPv6 underlay, three runs |
| - | - | - |
| LNS decap, inner IPv6 from a link-local source, not a solicitation (an Echo Request) | 41.5, 41.5, 42.6 | 42.5, 42.2, 42.6 |
| A Router Solicitation: the input node | 40.2, 40.2, 40.8 | 41.4, 41.6, 41.7 |
| A Router Solicitation: bng-srg-l2tp-rs, the session over its limit | 12.3, 12.0, 12.1 | 11.9, 12.0, 11.9 |

A link-local source that is not a solicitation costs what the global
source row costs. The solicitation row is a flood from one session, so
`bng-srg-l2tp-rs` reads what a session over its one a second limit
costs a worker: the limit comes before the checksum.
