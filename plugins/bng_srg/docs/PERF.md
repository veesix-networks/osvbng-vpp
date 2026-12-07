# bng_srg ND Clocks/Packet baseline

Measured 2026-10-24 with `PERF_SCENARIO=srg-nd-baseline.sh make
vpp-perf` (method and validity limits: perf/README.md). Release build,
VPP v26.06, containerized main thread on the dev workstation: numbers
are same-box relative, never absolute. This is the "before" for every
future change to the ND node; the ARP responder has no rig number (it
is control-plane rate and was never measured, ADR 0028).

| scenario | paced 50kpps (clk/pkt, vec 1) | saturated (clk/pkt, vec 256) |
| - | - | - |
| ns-gateway: bng-srg-nd, NS for the gateway from a subscriber, the NA built in place | 174 | 57.6 |
| ns-other: bng-srg-nd, NS for a target that is not a gateway, dropped | 186 | 23.6 |
| ra-guard: bng-srg-nd, an RA from the subscriber side, dropped | 120 | 18.9 |

Context nodes at saturation, same runs: ip6-input 9.2, pg0-output 2.7
on the answered path.

Reading it:

- Every ND packet pays the validation: the ICMPv6 checksum over the
  pseudo-header (ip6-local's head has not computed it when the arc
  runs), the length and the option walk; the guard's 19 clocks are
  that cost plus the drop, the other-target drop adds the gateway
  compare against the group's list and link-local.
- The answered NS adds the in-place rewrite (addresses swapped, the
  flags, the target link-layer option, the checksum recomputed) and
  the Ethernet rewind to the frame; it sits where an ARP reply would.
- None of it is on the subscriber's forwarding path: ND is
  control-plane rate (an NS per neighbor per reachable time, an RS
  per CPE boot), the RA sender runs on the main thread from its own
  timer and its frames are one per circuit per interval.
- The shows after the numbers are what the rig proves functionally
  (it asserts nothing; the osvbng lab's Robot suites do): a DAD probe
  from :: for the gateway is answered to all-nodes, the same NS with
  the group backup is dropped and counted, an RS is handed to the RA
  sender and answered unicast after the delay, a listener starts the
  unsolicited RAs at the configured interval (three within twelve
  seconds of a ten second interval, the initial burst), and `bng srg
  ra <if> del` sends the final RA.

## The PPP link path (ADR 0041 amendment)

The rig's topology is a single IPoE circuit, which has no PPPoE session
to frame an NS or RA inside (bng_pppoe is not loaded here, so nothing
decapsulates a 0x0057 frame to ip6-local). The link RA sender, the
in-session NA with no Target Link-Layer option and the per-link RS
intake share the same node and builders the numbers above cover; the
only per-link cost is the PPPoE L2 header in place of the circuit's own
rewrite, a few bytes written once per frame on a control-plane-rate
path. The link path on the wire (the RA framed in the session, the NA's
shape, the switchover) is proven by the osvbng lab's Robot suites
(tests/07-pppoe-local and tests/10-pppoe-switchover there), as the
circuit ARP responder is (ADR 0028): it was measured 2026-10-25 and the
circuit numbers above stayed within same-box noise of their baselines.

## The L2TP link path (osvbng ADR 0087 point 6)

No node on a packet path changed for it: the RA of a session inside a
tunnel is built by the same main-thread process from the same builder
and handed to `bng-l2tp-cp-encap`, which already carries a control
plane's PPP frames and the offloaded echo at control rate, and
bng_l2tp's input nodes gained no branch (a Router Solicitation inside
a tunnel was not looked for then; it is since osvbng ADR 0087 point 24,
and bng_l2tp's docs/PERF.md carries that branch's measurement). The cost per RA here is the two octet PPP
protocol in place of an L2 header, and in bng_l2tp the headers that
node writes for any PPP frame it is given. Neither is measured: both
run at control rate, one frame per session at its add, three in the
burst and one per interval.

What was measured, on 2026-12-05 with the build that carries the
change: `l2tp-baseline.sh` and `l2tp6-baseline.sh` three times each,
whose rows are the packet paths a session inside a tunnel uses and
which now load this plugin, and `srg-nd-baseline.sh` once, without
bng_l2tp, which ran to its end with this plugin loaded alone. The
L2TP rows are in bng_l2tp's docs/PERF.md beside their recorded values
("With bng_srg's Router Advertisement"): no row read high in all
three runs. The byte check in those scenarios (`an L2TP link's Router
Advertisement`) read as expected in all six runs: the frame the
session's peer receives, a repeated add, a change, the backup gate
and a session deleted under its RA state. The one run of
`srg-nd-baseline.sh` read the ND node at 61.2, 30.3 and 15.6 clocks
saturated for ns-gateway, ns-other and ra-guard, against the 57.6,
23.6 and 18.9 at the top of this file: one run on a box that was not
quiet, of a node whose source did not change, so the table above
stands until a three run median says otherwise.

## The backup gate (ADR 0083)

Measured 2026-12-04 on osvbng's tests/37-cgnat-pppoe lab, not on the
perf rig: `clear runtime` on the member about to go backup, one
switchover with sixteen flows at 100 packets a second, `show runtime`
two seconds later, three switchovers. Release build, two workers,
af-packet ports, same-box relative.

| node | calls | vectors | clk/pkt |
| - | - | - | - |
| bng-srg-backup-gate | 27 to 37 | 76 to 85 | 185 to 248 |
| error-drop, same runs | 48 to 87 | 110 to 159 | 138 to 193 |
| bng-pppoe-encap4, same runs | 79 to 108 | 245 to 286 | 312 to 347 |

Reading it:

- These are vectors of two to three packets on cold caches, the only
  shape the node sees: it runs on a member for the downstream the
  core still sends it after it went backup, about 80 frames in the
  125 ms the lab's core takes to converge, and every one of them is
  dropped. There is no saturated figure because nothing saturates it.
- A member on which every group is active does not have the feature
  on any interface, so the forwarding path of an active member is
  unchanged: no node, no load, no branch.
- On a port that carries an active group beside a backup one the
  node runs for the active group's frames too: one load of the
  interface's vector and one 48-bit compare per gated MAC, then the
  next feature. That path has no rig scenario yet; it joins the rig
  with the first deployment that splits a port's sessions over groups
  with different active members (osvbng ADR 0065).

## The Router Solicitation storm (osvbng ADR 0089)

Measured 2026-12-06 with `PERF_SCENARIO=srg-rs-baseline.sh make
vpp-perf` on the mlx5 host (release build, main thread
alone, nothing else on the box), the same scenario on the build before
the change and after it. Eight circuits that match any inner tag, one
S-VLAN each, 4,000 C-VLANs each: 32,000 subscribers, every one
soliciting about once a second.

| | before | after |
| - | - | - |
| rs-64: one RS from each of 64 C-VLANs of one S-VLAN, answered | 4 (59 folded into a multicast the circuit cannot send, 1 lost to a full hand-off queue) | 64 |
| rs-storm: solicitations handed to the main thread in 5 s | 2,560 (64 a second per circuit) | 39,394, of 160,416 offered: one per subscriber per 3.52 s |
| rs-storm: RAs sent in 5 s | 0 | 39,456 |
| rs-storm: answers pending at the end of the window | - | 1,876, a quarter second of the rate |
| rs-flood: one more subscriber at 100,000 pps, solicitations of the others handed in 5 s | 2,560 | 39,402 |
| a PPPoE link's add, RAs sent at once | 2 | 1 |
| 1,000 rogue RAs, the ND node's drop count | 2,000 | 1,000 |

The main thread's nodes in the storm, after: `bng-srg-rs` 664 clocks a
solicitation (two to a call: the queue hands the main thread a
worker's frame at a time and the rig's sender is paced), the RA
process about 24,000 clocks a wake for about 79 RAs, 300 clocks an RA
with its buffer, its frame and the checksum, `pg0-output` 12. A
solicitation answered costs the main thread about 1,000 clocks, so the
storm's 7,900 a second is under half a percent of one core, and the
most the process sends, 25,600 RAs a second, would be under two. With
4,000 more RA states, a listener each, the process's idle pass costs
136,000 clocks a second, 34 a state, where the two scans a wake of the
code before cost 297,000 a wake; the storm beside them measures as
without them (26,600 clocks a wake). One vlib frame per RA was kept:
at these figures a batch would save nothing that shows.

On the worker, `bng-srg-nd` in the storm is 140 clocks a solicitation
against 76 before: three in four are now refused by the subscriber's
slot (a hash of the tags and the MAC, one cache line of the table)
where four in five hundred were handed before, and the handed ones
carry the validation the refused ones skip.

The ND node's other paths, three runs before and after on the same
host (saturated, vectors of 256): the answered NS 93.3 to 94.3 before
and 90.7 to 92.3 after, the NS for another target 47.4 to 47.8 and
47.1 to 47.7, the RA guard 26.2 to 26.6 and 27.1 to 27.8. The guard's
clock is the test for a solicitation ahead of the validation. The
L2TP scenarios were not rerun: no line of bng_l2tp or of
`bng-srg-l2tp-rs` changed.
