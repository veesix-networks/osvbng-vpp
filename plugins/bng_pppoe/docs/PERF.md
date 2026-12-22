# bng_pppoe Clocks/Packet baseline

Measured 2026-10-18 with `PERF_SCENARIO=pppoe-baseline.sh make
vpp-perf` (method and validity limits: perf/README.md). Release build,
VPP v26.06, containerized main thread on the dev workstation: numbers
are same-box relative, never absolute. This is the "before" for every
future change to this plugin; there is no earlier number because the
plugin is new (ADR 0034: not a port of the upstream or v0 plugin).

| scenario | paced 50kpps (clk/pkt, vec 1) | saturated (clk/pkt, vec 256) |
| - | - | - |
| decap: bng-pppoe-input, IPv4 of a programmed session | 100 | 23.7 |
| spoofed: bng-pppoe-input, IPv4 from a wrong source, dropped | 94.5 | 21.2 |
| encap: bng-pppoe-encap4, IPv4 routed to the client | 110 | 17.8 |

The scenario also captures encapsulated frames leaving pg0 and checks
their bytes at rfc2516's offsets, because the first lab run found the
rewrite copy running into the IP header while every counter looked
right; a counter is not a proof of the bytes.

Context nodes at saturation for scale, same runs: ethernet-input 9.48,
bng-punt-pppoe-sess 2.59, ip4-input 10.4, ip4-lookup 12.6, pg0-output
2.73.

Reading it:

- The decap number is the bihash lookup, the header checks, the
  source compare, the advance and the per-session counter, at 300 byte
  frames. The spoofed drop is the same path without the counter and
  the advance, which is what the difference says it costs.
- The encap number is the session line load, the TTL and MRU checks,
  the 32 byte rewrite copy and the LENGTH write; the DPO resolution
  itself is in ip4-lookup's number, where a normal adjacency would also
  be.
- Memory: main heap flat across the three scenarios (255.89m populated
  of 512m before and after); nothing on either path allocates.
- The echo path is control-plane rate and is not measured; the
  scenario proves it functionally instead (an Echo-Request answered,
  requests generated on the interval, the miss count reaching the limit
  with the event counted, a backup interface answering nothing and
  holding the count at zero).

Follow-up measurement owed: session add and delete under VPP's API
barrier at storm rates (adds per second with workers forwarding), which
decides whether the mp-safe handler with a preallocated pool is needed.

## IPv6 (ADR 0042 amendment)

Measured 2026-10-25 with `PERF_SCENARIO=pppoe6-baseline.sh make
vpp-perf`, same box and method. The IPv4 scenarios above were re-run on
this build and stayed within same-box noise of their baselines (decap
98.1/23.9, spoofed 96.8/22.4, encap 108/17.5), so the second cache line
and the added branches cost the IPv4 path nothing measurable.

| scenario | paced 50kpps (clk/pkt, vec 1) | saturated (clk/pkt, vec 256) |
| - | - | - |
| forward6: bng-pppoe-input, IPv6 from the SLAAC /64 of a session | 105 | 25.5 |
| forward6-pd: bng-pppoe-input, IPv6 from inside the delegated prefix | 106 | 27.7 |
| spoofed6: bng-pppoe-input, IPv6 from a source outside every prefix, dropped | 106 | 27.9 |
| encap6: bng-pppoe-encap6, IPv6 routed to the client | 122 | 17.9 |

Reading it:

- The decap6 saturated number is the bihash lookup, the second-line
  prefetch, the source-scope test and the masked prefix compares, and
  the advance; it sits just above the IPv4 decap because the prefix
  compare is three masked tests on the second line rather than one /32
  equality on the first. The forward6-pd and spoofed6 numbers are the
  same path reaching the delegated-prefix compare and the all-miss drop.
- The encap6 number is the session line load, the hop limit and MRU
  checks, the rewrite copy with the 0x0057 patch and the LENGTH write;
  the DPO resolution is in ip6-lookup's number as a normal adjacency
  would be.
- The shows prove the rest functionally (the rig asserts nothing): an
  oversized packet drawing ICMPv6 Packet Too Big and never a fragment,
  a link-local source to a global destination dropped `ip6 off link`,
  and a DHCPv6 datagram to UDP 547 punted as PPPOE_SESSION.
- The RA, the NA and the in-band DHCPv6 exchange on the wire are proven
  by the osvbng lab's Robot suites (tests/07, 10 there), as the IPv4
  echo rule is.

## The MSS clamp (ADR 0043)

Measured 2026-10-25 with `PERF_SCENARIO=pppoe-baseline.sh make vpp-perf`
and the IPv6 scenario, same box and method, the session programmed with
`mss 1452 1432` so every data packet takes the clamp's per-packet test
(the protocol compare, then the SYN flag for TCP). Two runs of the IPv4
scenario, one of the IPv6; the saturated column is the one to read.

| scenario | before (clk/pkt, vec 256) | after, run 1 | after, run 2 |
| - | - | - | - |
| decap: bng-pppoe-input, IPv4 UDP of a session | 23.7 | 25.6 | 25.5 |
| spoofed: bng-pppoe-input, dropped before the session line | 21.2 | 23.2 | 23.4 |
| syn: bng-pppoe-input, every frame a TCP SYN with MSS 65535, clamped | - | 37.0 | 37.0 |
| encap: bng-pppoe-encap4, IPv4 UDP to the client | 17.8 | 17.0 | 17.4 |
| forward6: bng-pppoe-input, IPv6 from the SLAAC /64 | 25.5 | 27.5 | - |
| forward6-pd: bng-pppoe-input, IPv6 from the delegated prefix | 27.7 | 30.9 | - |
| spoofed6: bng-pppoe-input, dropped at the prefix compare | 27.9 | 27.8 | - |
| encap6: bng-pppoe-encap6, IPv6 to the client | 17.9 | 17.9 | - |

Reading it:

- The input paths read about two clocks higher than the October 18
  baseline, the spoofed drop included, which never reaches the clamp
  (it leaves at the source compare, before any mss field is read). A
  move the clamp cannot explain is this build's code layout, not the
  clamp; the clamp's own cost on a non-SYN packet is the protocol
  compare against a header already loaded and one u16 read from the
  session line already loaded, bounded by the difference between the
  decap and the spoofed moves, under a clock. The encap paths are flat
  or lower on both runs.
- The SYN path is the clamp's real cost and the rare one: 37.0 against
  the 25.5 decap, so 11.5 clocks per SYN for the option walk (one
  option here), the unaligned MSS store and the incremental checksum
  fold. A connection pays it twice, once per direction, and never
  again; "TCP SYN MSS clamped" counted every frame of the stream
  (168985600 of 168985600 at saturation).
- The shows prove the mechanism in the rig (the rig asserts nothing):
  `show bng_pppoe sessions` prints `mss 1452 1432` on the circuit line,
  and the counter names the rewrite. The values on the wire are proven
  by the osvbng lab (tests/08, 10 there) with a raw SYN read on the far
  side.

## The bridge member (2.2)

Measured 2026-12-04 with `pppoe-baseline.sh` and `pppoe6-baseline.sh`,
once on main and once on the build that adds the bridge member, back
to back on the same box. The input node tests one session flag before
its IPv4 branch; the session line moved the owner ahead of a union of
the MSS pair and the bridge index, so it did not grow. The budget is
five clocks on every row.

| scenario (saturated, clk/pkt) | before | after |
| - | - | - |
| decap: bng-pppoe-input, IPv4 UDP of a session | 28.2 | 28.3 |
| spoofed: dropped before the session line | 34.6 | 35.8 |
| syn: every frame clamped | 38.8 | 40.0 |
| encap: bng-pppoe-encap4 | 20.5 | 20.2 |
| forward6: IPv6 from the SLAAC /64 | 29.8 | 31.1 |
| forward6-pd: IPv6 from the delegated prefix | 32.8 | 34.1 |
| spoofed6: dropped at the prefix compare | 91.0 | 90.5 |
| encap6: bng-pppoe-encap6 | 21.5 | 21.4 |

Every row is inside the budget. The absolute figures are higher than
October's on both builds, main included, so the box and the toolchain
moved, not this path. The bridged path itself is measured in
bng_l2tp's PERF.md.

## A bridged session counts its IP only

Measured 2026-12-14 with `l2tp-baseline.sh`, main and the change back
to back on the same box, main measured again after the change to rule
out the order of the runs. A bridged frame that is not IP is no longer
counted as a packet, so the bridge branch of the input node counts
under a test and the encap passes the test's result as the packet
count.

The counter of the bridge branch is a function of its own,
`count_bridged`, kept out of line. Written in the branch, either as
`ip_len != 0` for the packet count or under `if (ip_len)`, it moved
the terminated IPv4 decap, which never runs it, from 46.7 to 56.8 and
53.3 clocks: the branch is cold, but its code changed how the whole
node was laid out. Out of line, the node's hot rows are where they
were.

| scenario (saturated, clk/pkt) | main | counter in the branch | counter out of line |
| - | - | - | - |
| pppoe-decap4: bng-pppoe-input, a terminated session | 46.7 | 56.8 | 44.5 |
| pppoe-decap6: bng-pppoe-input, a terminated session | 58.4 | 58.7 | 58.2 |
| bridge-up, checksum off: bng-pppoe-input | 52.1 | 52.8 | 52.9 |
| bridge-up, checksum node: bng-pppoe-input | 52.1 | 52.3 | 52.6 |
| bridge-down: bng-pppoe-bridge-encap | 38.2 | 35.3 | 35.3 |

Each figure is the mean of the runs taken (two to five); a row's runs
differ by under half a clock except bridge-up, whose runs on main
alone span 50.7 to 54.0, so its three columns are one figure.

## A session's frames reach its owner (osvbng ADR 0119)

Measured 2026-12-18 on the lab's load rig, not on the Clocks/Packet
rig: deploy/box on both ports of a ConnectX-5 Ex, eight workers, a
thousand PPPoE sessions under the mix of packet sizes each way for a
minute, BNG Blaster the generator (osvbng tests/67-load-steady's
case, by hand). Upstream of every session arrives on one queue of the
access port unless the card steers it.

| What brings a frame to its owner | 10 Gb/s each way | 15 Gb/s | 20 Gb/s |
| --- | --- | --- | --- |
| nothing (before): one worker carries the upstream | nothing lost | 18.1 % of upstream lost | - |
| the hand-off in bng-pppoe-input alone | nothing lost | 2.8 % of upstream lost | - |
| the spread at receive (`bng_pppoe steering software`) | nothing lost | nothing lost | 14.1 % of upstream lost |
| the card's rules | - | nothing lost | upstream whole; the generator did not count the downstream |

On the worker polling the queue, with the spread: dpdk-input 175
clocks a packet, bng-pppoe-spread 100. The spread's cost is the
packet's first line, which nothing before it reads, and the enqueue;
prefetching the session table's bucket in a first pass moved it from
100 to 99 and was not kept. A rule costs the ConnectX-5 270
microseconds to install and 190 to remove. Asked under the barrier, a
thousand sessions leaving together delayed other sessions' frames by
up to 16 ms and a flow lost up to 24 frames; asked by the process,
the largest delay of the run was 0.65 ms and no flow lost a frame.

## Where the data path's code starts

Measured 2026-12-18 with `PERF_SCENARIO=pppoe-baseline.sh make
vpp-perf` on a lab node, two runs a column, saturated, clocks a
packet. The change of ADR 0119 adds one compare of a loaded field to
bng-pppoe-input's IP paths and nothing to the encap nodes, yet the
first build of it showed bng-pppoe-encap4 at 31.7 where main had
27.9. Main with nothing changed but the order of its sources in
CMakeLists.txt showed 31.3: the node's cost depended on what the
linker had put ahead of it. The data path's sources are now compiled
with `-falign-functions=64 -falign-loops=32`.

| scenario | main | main, sources reordered | ADR 0119, unaligned | functions aligned | functions and loops aligned |
| --- | --- | --- | --- | --- | --- |
| decap: bng-pppoe-input | 45.0 | 44.7 | 46.2 | 42.7 | 44.2 |
| spoofed: bng-pppoe-input | 50.4 | 50.4 | 50.9 | 51.8 | 52.4 |
| syn: bng-pppoe-input | 60.7 | 60.6 | 61.2 | 59.5 | 61.8 |
| encap: bng-pppoe-encap4 | 27.9 | 31.3 | 31.7 | 30.9 | 28.9 |

The last column is what is built: the two forwarding paths together
cost 73.1 where main's cost 72.9, and neither moves with the link
order by more than a clock. The source check's drop path is two
clocks dearer for it.

## A circuit of many lines (osvbng ADR 0129, api 2.4, 2026-12-22)

The test that holds a session to its own C-VLAN on a circuit that
matches any inner tag. Lab node (Xeon Gold 5120, 2.2 GHz), release
build, VPP v26.06, the rig's main thread alone, `pppoe-baseline.sh` and
`pppoe6-baseline.sh`, three runs, saturated (clk/pkt, vec 256).

| scenario | before | after |
| - | - | - |
| decap: untagged | 48.6, 44.1, 44.1 | 41.2, 41.2, 41.1 |
| qinq: two exact tags | 48.9, 44.1, 44.1 | 41.2, 41.3, 41.3 |
| line: any inner tag, the session's own | 44.6, 45.8, 44.3 | 43.2, 42.7, 42.8 |
| wrong-line: another line's tag | 44.7, 46.0, 44.3, forwarded | 33.0, 33.0, 33.0, dropped |
| spoofed | 52.2, 52.3, 51.9 | 48.8, 48.8, 48.9 |
| encap | 28.7, 28.7, 28.8 | 28.8, 28.8, 29.0 |
| forward6 | 63.7, 63.9, 63.2 | 62.1, 61.7, 62.2 |
| forward6-pd | 62.6, 70.2, 66.0 | 62.6, 64.3, 63.9 |
| spoofed6 | 122, 122, 122 | 125, 125, 125 |
| encap6 | 30.4, 31.9, 30.4 | 30.6, 30.6, 30.4 |

No path that forwards is slower. The test adds work and the rows went
down, so what moved them is the build's layout (bng_ipoe's PERF.md, the
section of the same name, takes the two apart); the line row against
the qinq row, in one build, says what the test costs where it is used:
1.6 clocks.
