# cgnat Clocks/Packet baseline

Measured with `PERF_SCENARIO=cgnat-baseline.sh make vpp-perf` (method
and validity limits: perf/README.md; the scenarios are described at
the top of perf/cgnat-baseline.sh). Release build, VPP v26.06. The
rows that matter are the hardware hosts' (ADR 0053): hw-x520 (Xeon
Gold 5120 at 2.2 GHz, two NUMA nodes, bare metal) and hw-mlx5 (a KVM
guest, two sockets of eight cores), `WORKERS=4 WORKER_CORES=1-4
MEASURE_SECONDS=5 SESSIONS_MANY=1000000 SESSIONS_FIRST=1000000`, one
run per host after the last change. The dev workstation's numbers
(`WORKERS=4`, 200000 flows, 3 s samples) are relative only.

Four measurements: 2026-11-21, API 1.0, the first build of the plugin
(vbng #455); 2026-11-23, API 1.1, with the PPPoE circuit, the ICMP
paths, hairpinning, fragments and the portless refusal (vbng #456);
2026-11-23, API 1.2, with block ranges and the destination bypass
(vbng #457); 2026-11-24, API 1.3, with the refusal event's reason and
protocol and the plugin measured without the session plugins (osvbng
#458, `PERF_SCENARIO=cgnat-standalone.sh`, the second table). The 1.3
figures are the current ones; the 1.2, 1.1 and 1.0 figures follow in
brackets where a row existed then, so the cost of each minor's
hit-path change is visible. Nothing on the hit path changed in 1.3
either: in2out 116 and 116 against 1.2's 106 and 112 and 1.1's 113
and 111, out2in 73.2 and 75.3 against 72.8 and 73.4, the run's noise
on the hit rows (the 1.3 reading below has the pass rows, which move
with the node's code layout). The dev box column is the 1.2 run's for
the first table; the 1.3 dev run was the standalone scenario.

A fifth build, 2026-11-25, the per-worker open-addressing session
tables in place of the two bihash tables (vbng #461, ADR 0064; the API
stays 1.3): measured on the dev box against the 1.3 plugin on the same
day and the same tree (the third table, "The session tables" below).
Its hardware rows are the release cycle's (ADR 0063: hw.yml's perf
job on a release tag), and the two tables above keep the 1.3 figures
until it runs.

One IPoE session on pg0 under a pool whose outside prefix is routed to
pg1, 300 byte UDP frames, the mapping on one owner worker (bng_qos's
pick), the stream on the owner unless the row says otherwise.
Saturated, vectors per call 256:

| scenario | node | hw-x520 | hw-mlx5 | dev box |
| - | - | - | - | - |
| forward: a session's IPv4 with no pool programmed | cgnat-in2out, passed uncounted | 43.7 (44.0, 44.8, 44.0) | 46.8 (45.4, 48.8, 46.5) | 17.2 |
| forward-natless: a pool programmed, the session's table in no pool | cgnat-in2out, passed | 44.1 (44.1, 44.7, 43.1) | 46.4 (45.9, 48.3, 44.6) | 17.7 |
| in2out: one flow, the session hit, the rewrite | cgnat-in2out | 116 (106, 113, 87.3) | 116 (112, 111, 95.3) | 78.4 |
| out2in: one flow, the session hit, the rewrite | cgnat-out2in | 73.2 (72.8, 72.9, 69.6) | 75.3 (73.4, 74.1, 73.2) | 52.1 |
| icmp-echo: an Echo Request through in2out, the identifier mapped | cgnat-in2out | 123 (119, 118) | 126 (124, 122) | 72.6 |
| icmp-error-out2in: a Destination Unreachable from pg1 about a translated flow | cgnat-out2in | 135 (134, 134) | 142 (138, 140) | 73.4 |
| icmp-error-in2out: the same from the subscriber about an inbound flow | cgnat-in2out | 165 (154, 153) | 157 (168, 159) | 91.2 |
| hairpin: a flow to a second mapping's outside endpoint, the owners differ | cgnat-in2out on the sender; cgnat-out2in-owner on the destination's owner | 136 / 155 (134 / 155, 135 / 149) | 245 / 491 (133 / 162, 307 / 300) | 87.2 / 47.7 |
| fragments: two-fragment datagrams through in2out | cgnat-in2out per visit (two visits a fragment) | 74.1 (70.5, 66.7) | 76.0 (75.1, 74.1) | 45.3 |
| portless: GRE from the session, the drop and one ICMP a second | cgnat-in2out | 68.8 (67.1, 65.0) | 70.7 (69.9, 66.6) | 31.0 |
| ttl-pass: the session's packets with TTL 1, passed untranslated | cgnat-in2out | 45.3 (39.5, 41.4) | 46.1 (40.6, 42.2) | 25.3 |
| bypass: a flow to a no-translate destination, four entries with the match last (1.2) | cgnat-in2out, passed | 70.9 (64.8) | 72.1 (66.9) | 44.1 |
| bypass-32: the same with thirty-two entries (1.2) | cgnat-in2out, passed | 96.6 (96.2) | 97.8 (97.8) | 74.4 |
| in2out-range: the one flow with the mapping's block a range of sixteen block sizes (1.2) | cgnat-in2out | 115 (105) | 117 (110) | 78.6 |
| out2in-range (1.2) | cgnat-out2in | 75.6 (72.3) | 75.9 (73.2) | 52.4 |
| in2out-vrf: the one flow with the session, the mapping and the pool's inside table 100 (1.2) | cgnat-in2out | 115 (105) | 117 (106) | 79.9 |
| out2in-vrf (1.2) | cgnat-out2in | 73.2 (71.8) | 75.0 (74.2) | 52.0 |
| in2out-1k: a thousand flows of one inside port | cgnat-in2out | 116 (108, 114, 89.5) | 120 (113, 114, 94.4) | 79.9 |
| out2in-1k | cgnat-out2in | 77.3 (76.9, 77.9, 72.1) | 81.9 (80.5, 81.5, 76.3) | 53.7 |
| in2out-many: a million flows on the owner (200000 on the dev box) | cgnat-in2out | 199 (199, 201, 190) | 308 (213, 210, 207) | 242 |
| first-packet: a million packets each a flow's first, cold tables (200000 on the dev box) | cgnat-in2out | 946 (1030, 1030, 897) | 1000 (1110, 1100, 956) | 870 |
| first-packet-warm: the next million, a million sessions already held | cgnat-in2out | 1830 (1870, 1940, 1870) | 1990 (2010, 2090, 2040) | 1480 |
| first-packet-range: the cold create with the block a range of sixteen block sizes (1.2) | cgnat-in2out | 927 (1030) | 1000 (1120) | 862 |
| in2out-handoff: three workers send, one owns | cgnat-in2out on a sender / on the owner | 60 to 65 / 161 (60 / 155, 60 / 158, 57 / 152) | 62 to 68 / 216 (61 to 69 / 215, 60 to 75 / 182, 57 to 64 / 236) | 30 / 79 |
| out2in-handoff | cgnat-out2in on a sender / cgnat-out2in-owner | 57 to 58 / 141 (58 / 140, 57 / 142, 52 / 127) | 56 to 68 / 312 (57 to 66 / 314, 60 to 66 / 263, 53 to 57 / 298) | 27 / 48 |

Context nodes at saturation on hw-x520, same run: bng-ipoe-input
37.5 to 38, ip4-lookup 17.4, ip4-rewrite 18.3, bng-ipoe-encap4 33.2,
pg1-output 4.2; on hw-mlx5 bng-ipoe-input 38 to 39, ip4-lookup 17.6,
ip4-rewrite 18.6, bng-ipoe-encap4 34.3.

The plugin without the session plugins (1.3, vbng #458; design/cgnat.md,
the fourth section's measurement): `PERF_SCENARIO=cgnat-standalone.sh`,
the same hosts and settings, bng_ipoe and bng_pppoe disabled, pg0 a
routed interface in table 0 with cgnat-in2out enabled on it and a
static mapping on its one inside address, 300 byte UDP frames,
saturated. The forward row is the routed path without the feature
(the mapping deleted and the feature off), as a packet of an interface
of a table with no pool costs. A second life of VPP without bng_qos
follows: the plugin loads, its ready line says `bng_qos absent`, a
pool is refused with `Feature disabled by configuration`, and the
forward row is unchanged.

| scenario | node | hw-x520 | hw-mlx5 | dev box |
| - | - | - | - | - |
| standalone-forward: the routed path, no pool | ip4-input / ip4-lookup / ip4-rewrite / pg1-output | 17.8 / 18.6 / 18.0 / 4.1 | 17.7 / 18.6 / 18.1 / 4.1 | 10.7 |
| standalone-in2out: the one flow, the static mapping's session hit | cgnat-in2out (ip4-input ahead of it) | 118 (25.7) | 120 (26.2) | 81.2 |
| standalone-out2in | cgnat-out2in | 72.9 | 75.1 | 51.3 |
| standalone-first-packet: a million packets each a flow's first, cold tables | cgnat-in2out | 1050 | 1120 | 868 |
| no-qos: the second life, the routed path with the pool refused | ip4-input / ip4-lookup / ip4-rewrite / pg1-output | 17.8 / 18.7 / 18.2 / 4.1 | 17.7 / 18.6 / 18.2 / 4.1 | 10.7 |

The 1.0 owner rows measured the owner copy of in2out
(`cgnat-in2out-owner`), since folded into the node: the copy was not on
the ip4-unicast arc and left through an arc next index that was not
its own (docs/ARCHITECTURE.md, the handoff). The owner's figure is
now the same node on the owner's thread.

Reading it against ADR 0062 point 6's budget (context/design/cgnat.md,
"The measurement", all three sections). The 1.2 rows first (osvbng
#457, the third section's budget):

- bypass: a flow to a destination in the pool's no-translate set, the
  session table missing every packet (no session is made for a
  bypassed flow) and the match running last over four entries: 64.8
  on x520 and 66.9 on mlx5, 21 over the forward of the run against
  the budget of 80 (a bypassed flow costs no more than a translated
  one; it costs less than half). With thirty-two entries, the match
  last: 96.2 and 97.8, stated. The compare is a masked load per entry
  from one cache line of compact entries; the miss path pays the
  session bucket's lookup before it. The hit path pays nothing: the
  in2out row did not move.
- in2out-range and out2in-range: the mapping's one block a range of
  sixteen block sizes (8192 ports), 105 and 72.3 on x520, 110 and 73.2
  on mlx5, against the one-block rows' 106 and 72.8: inside the hit
  rows' budgets, the range's bitmap and rest ring sixteen times the
  size and nothing else different on the path (the keyed slot is a
  modulo whatever the length). The create on the range (first-packet-
  range) 1030 and 1120 against the one-block cold row's 1030 and 1110:
  the create row's class, over the amended cold budget of 1000 by the
  same 3 and 10 percent as the 1.1 cold row, which Brandon decided on
  2026-11-23 stays at 1000 and is recorded over (vbng #461 the lever);
  this row is recorded with it.
- in2out-vrf and out2in-vrf: the session, the mapping and the pool's
  inside table 100 with the outside in table 0, 105 and 71.8 on x520,
  106 and 74.2 on mlx5: the one-block rows within noise, as the design
  says (the table is a number in every key; the translated packet
  continues in table 100, the reply enters table 0 where the DPO is).
- the 1.1 rows under 1.2: in2out 106 against 113 (the run's noise;
  the node did not change), out2in 72.8 against 72.9, the ICMP rows
  within 1 to 9, the hairpin owner on mlx5 162 against 307 (the VM's
  run-to-run variance on the cross-core row), the handoff owner on
  mlx5 215 and 314 against 182 and 263 (the same variance, the bare
  metal host's 155 and 140 against 158 and 142), the create rows 1030
  and 1870 against 1030 and 1940, churn 21 and 27 ms with the barrier
  count unchanged, rtt x520 min 2 median 4 p90 12 max 77 and mlx5 min
  10 median 22 p90 38 max 105 microseconds (one population), beside
  10004 of 10004 counted at their owners, median 11 and 14
  microseconds. The first x520 run of 1.2 read the forward row at 74
  on thread 1 with every other row normal; the rerun read 44.0, which
  is the table (the rig's lesson of 2026-11-23: rerun before
  theorising).

The 1.3 reading (vbng #458, the fourth section's budget):

- standalone in2out and out2in: 118 and 72.9 on x520, 120 and 75.1
  on mlx5 as the nodes, against the BNG rows' 116 and 73.2, 116 and
  75.3: the same nodes doing the same work, the session plugins
  absent from the path and nothing in the node asking about them (the
  owner is bng_qos's whatever the access plugin). Inside the BNG hit
  rows' budget (at most 80 over the forward: 74 over the 44 and 46 of
  a passed packet). The path a translated packet takes is shorter
  than the BNG one, as the design expected: ip4-input 25.7, the node
  118, ip4-lookup 18.8, ip4-rewrite 18.9, pg1-output 4.2, 186 on x520,
  against bng-ipoe-input 38, the node 116, ip4-lookup 17.4,
  ip4-rewrite 18.3, bng-ipoe-encap4 33.2, pg1-output 4.2, 227; the 7.9
  ip4-input gains over the forward row is the feature arc's dispatch,
  paid once per packet on an interface with the feature on.
- standalone-first-packet: 1050 and 1120 against the BNG create's 946
  and 1000. The create on a routed interface is the create of the
  session rows with the first-packet handoff's frame queue in front of
  it (pg0 is one interface, the stream lands on the owner's thread
  by its own worker choice), 11 and 12 percent over the session rows
  and over the amended cold budget of 1000 as the create rows are
  (recorded over since 1.1, vbng #461 the lever).
- no-qos: the plugin without bng_qos loads, advertises no mode (the
  capability's nat_modes empty), refuses the pool by name and leaves
  the routed path at the forward row: 17.8 / 18.7 / 18.2 / 4.1
  against 17.8 / 18.6 / 18.0 / 4.1.
- drop_unmapped: the bit is read on the owner table's miss alone (a
  source with no mapping), so no row with a mapping pays for it; the
  drop itself, and the receive-route lookup that lets the node's own
  traffic through, are a path no budget prices.
- the mlx5 cross-core rows: hairpin 245 / 491 and in2out-many 308 on
  this run against 141 / 164 and 216 on the run before it with the
  same source on those paths, the VM's run-to-run variance on the
  rows that move lines between cores (the 1.1 reading saw 307 / 300);
  the bare metal host read 136 / 155 and 199 both times.
- the code layout lesson (the pass rows). The first 1.3 build wrote
  the quota event's raise inline in the node beside the exhaustion's,
  one cold call more in the node function, and the pass rows moved on
  both hosts with nothing on their path changed: ttl-pass 50.3 and
  51.6 (39.5 and 40.6 in 1.2), bypass 74.1 and 75.7 (64.8 and 66.9),
  bypass-32 116 and 118 (96.2 and 97.8), in2out 112 and 116. An x520
  rerun of the same binary repeated every row to the clock, so it
  was the binary, not the run. Both raises moved into one noinline
  helper off the node body (`refusal_event`), and the rows came back
  on that build: bypass 71.4 and 72.0, bypass-32 97.7 and 98.8,
  ttl-pass 43.2 on mlx5 and 52.0 on x520. The drop_unmapped branch
  on the miss path then moved them again, on both hosts this time:
  ttl-pass 49.4 and 51.0, bypass 79.9 and 81.6, bypass-32 124 and
  127, the hit rows unmoved. The receive-route check inside that
  branch, the final build, moved them back: ttl-pass 45.3 and 46.1,
  bypass 70.9 and 72.1, bypass-32 96.6 and 97.8, the 1.2 figures
  within noise (ttl-pass is 1.2 over the pass row on x520, 0.3 under
  it on mlx5, the pass row itself having moved 0.3 and 0.2 between
  runs). Four builds, the same source on these paths, four readings
  of the pass rows: the node function is large enough that where the
  compiler lays its cold blocks decides the pass rows' clocks, by up
  to 25 percent on a 40-clock row. Every pass row is inside its
  budget on this build. The lever against the next move is
  structural, not another helper: the miss path (the create, the
  bypass match, the refusals, the unmapped source) out of the node
  function into its own, so the hit and pass paths' layout stops
  moving with it, which vbng #461's table work is the place for.
- the event's reason and protocol ride in the refusal event's struct
  (two bytes in a per-thread ring entry drained by the main thread),
  off the hit path; the event rate is the mapping's one-per-second
  clock, shared by both reasons, so a mapping at its session limit
  raises one event a second whichever refusal is current.

The 1.1 reading, kept for the rows it explains:

- in2out on the owner over the untranslated forward of the same run:
  113 against 44.8 on x520, plus 68; 111 against 48.8 on mlx5, plus 62;
  budget at most 80 over the forward. Inside it, and 25 above 1.0's
  hit: 1.1 classifies every packet (fragment, portless, ICMP query or
  error, flow), reads the TTL and the session's hairpin flag, and
  rewrites the IPv4 Identification of a DF-clear datagram (rfc6864
  5.3.1, one incremental checksum update). The two tables, the
  rewrite with two checksums, the refresh and the counters are the
  rest, as before.
- out2in on the owner: 72.9 and 74.1 as the whole node, 3 above 1.0
  (the classification and the origin record for the encap node's
  ICMP errors). Inside the budget.
- the ICMP rows: an echo through in2out is 5 and 11 over the in2out
  row (budget 40): the identifier is the port, nothing else differs.
  An error from outside through out2in is 134 and 140 as the whole
  node, 21 and 29 over the in2out row (budget 120 over it): the
  validation of the inner header, the block owner from the inner
  source port, the reverse EIM lookup, the inner header reverted and
  the outer destination set with their checksums. An error from the
  subscriber through in2out is 40 and 48 over the in2out row (budget
  120): the inner packet is one the subscriber received, so its
  mapping is the session's own, found through the in2out table.
- hairpin: in2out on the sender then cgnat-out2in-owner on the
  destination block's owner, 135 plus 149 on x520 (the two rows plus
  the named handoff, the sender's rewrite included); on the VM 307
  plus 300. The owner's pass reads a header the sending core just
  rewrote, the one row where the handed-off buffer's lines are
  modified in another core's cache; the VM pays more for that than
  the bare metal host, as in the handoff rows.
- fragments: each fragment visits in2out twice (to the shallow
  reassembly and back with its datagram's ports in the metadata) at
  66.7 a visit on x520, plus the reassembly's 66.3: about 200 a
  fragment, 74.1 and 69.7 on mlx5. The row is stated, not budgeted;
  an unfragmented packet never enters the reassembly.
- portless: 65 and 67 for the drop, the counters and the one ICMP a
  second (ip4-icmp-error ran 5 times in 5 s). Stated.
- ttl-pass: 41.4 and 42.2, inside the no-mapping pass row (44.7 and
  48.3) as the budget asks: the pass is the TTL compare after the
  owner lookup.
- the handoff per handed-off packet (the sender's node plus the owner
  node's cost over the on-owner path): x520 in2out 60 plus (158 - 113)
  = 105, out2in 57 plus (142 - 73) = 126, inside the 150; mlx5 in2out
  about 65 plus (182 - 111) = 136, inside it this time, out2in about
  62 plus (263 - 74) = 251, above it as in 1.0. Three workers saturate
  one owner whose frame queue is full most of the time (congestion
  drops 247 and 265 million over the run), and the VM's cross-core
  line transfers cost more than the bare metal host's. The bare metal
  host is the row the design doc holds; the VM's figure is noted
  beside it.
- cross-socket (scenario 3), hw-mlx5 with `WORKER_CORES=1-2,9-10`, the
  owner on thread 2 (socket 0), one sender at a time saturating it:
  the near sender (thread 1, socket 0) 101 in2out and 89 out2in with
  the owner at 252 and 398, so 242 and 413 per handed-off packet; the
  two far senders (threads 3 and 4, socket 1) 59 and 126 in2out, 60
  and 175 out2in, with the owner at 192 and 191, so 141 to 207 and
  177 to 292 per handed-off packet. One sender saturating one owner is
  a harder case than three sharing it (the queue is never empty and
  every frame is full), which is why the near figures sit above the
  four-worker row's and the two far senders' above the near one's;
  the second of two senders into one full queue pays the slot
  contention (126 and 175 against the first's 59 and 60). The near
  figure is the row of record as the design says, the far one is
  noted; on this VM the guest's two sockets are the hypervisor's
  placement, not a measured NUMA distance.
- beside (scenario 6): one session saturating its owner, a thousand
  mappings on every worker sending one packet a second each from a
  worker that is not the owner. The thousand's in-dataplane time on
  the sending worker from the trace: x520 2541 packets, median 11,
  p90 369, max 369 microseconds; mlx5 median 14, p90 411; the dev box
  median 2, p90 171. Every one of the 10003 (10004) packets sent in
  the ten seconds was counted by its mapping on its owner, a quarter
  of them on the saturated one, none lost: the saturated owner's
  queue is never full of the thousand's packets (one frame a second),
  so the handoff is admitted and the owner's loop reaches it within
  its vector. One population; the tail is the sending worker's own
  loop at a packet a millisecond, which also shows in the paced rows'
  clocks at one vector a call.
- the create: 1030 and 1100 cold, 1940 and 2090 with a million
  sessions already held on the worker, against the amended budget of
  at most 1000 cold and at most 2100 warm. The warm row is inside;
  the cold row is 3 and 10 percent over and 130 to 140 above 1.0's
  897 and 956. The create path itself gained the hairpin decision
  (one prefix compare per flow) and the hit path's classification;
  the warm row, where every table line misses anyway, moved by 50 to
  70, so the rest of the cold row's growth is the first touch of the
  tables under a heap now reserved at 8 GB for the handoff rows (the
  main heap populated 2.0 GB after the million-flow rows, 3.0 GB
  after the create rows on x520, 2.5 GB on mlx5). The lever is still
  the per-worker open-addressing session table (vbng #461).
- the NAT-less subscriber: 44.7 and 48.3 as the node's pass; the
  feature is enabled only on a circuit with a mapping, so a NAT-less
  subscriber pays 0, as decided in 1.0.
- churn: 1000 mappings added and deleted five times under in2out in
  21 ms on x520 and 27 ms on mlx5 (10 to 11 ms of it waiting for the
  owners to drain), the barrier count unchanged across it (CGN-93).
  The in2out node under the churn: 113 and 110, unchanged.
- rtt: one flow at one packet per second over a minute, the
  in-dataplane time of each packet from the trace: x520 min 2, median
  3, p90 12, max 55 microseconds (51 of 60 under 10); mlx5 min 8,
  median 21, p90 43, max 102. One population with a tail, no second
  mode (ADR 0062 point 6's scenario 5).
- pool-flap: the pool deleted and re-added three times under in2out:
  11 barriers over the whole run (one per pool upsert, delete or
  resize) and the in2out node unchanged at 113 and 110.
- memory: the main heap at 2.0 GB populated after the million-flow
  rows (8 GB reserved), flat across the hit rows; the create rows grew
  it to 3.0 GB on x520 and 2.5 GB on mlx5 as the tables' pages were
  first touched.

## The session tables (2026-11-25, vbng #461)

The two `bihash_16_8` session tables of every worker replaced by
open-addressing tables (`cgnat_table.h`: 32-byte slots two to a line,
crc32c home slot, linear probe, backward-shift delete, the pages
written at init), sized to the sum of the worker's pool shares and
remade under the pool change's barrier; the create's four table lines
prefetched before the expiry and the EIM work. The dev box, `WORKERS=4
MEASURE_SECONDS=3 SESSIONS_MANY=200000 SESSIONS_FIRST=200000`, the 1.3
plugin and this one built in the same tree and run one after the
other; saturated, vectors per call 256, the owner's thread:

| scenario | node | 1.3 | this build |
| - | - | - | - |
| forward | cgnat-in2out, passed uncounted | 17.0 | 16.4 |
| in2out: one flow, the session hit | cgnat-in2out | 75.2 | 68.5 |
| out2in | cgnat-out2in | 51.1 | 47.1 |
| in2out-1k | cgnat-in2out | 77.2 | 70.6 |
| out2in-1k | cgnat-out2in | 53.1 | 48.4 |
| in2out-many: 200000 flows on the owner | cgnat-in2out | 228 | 202 |
| first-packet: 200000 packets each a flow's first, cold tables | cgnat-in2out | 912 | 621 |
| first-packet-warm: the next 200000, 200000 sessions held | cgnat-in2out | 1510 | 834 |
| first-packet-range: the cold create on a range of sixteen block sizes | cgnat-in2out | 874 | 619 |
| in2out-range / out2in-range | the two nodes | 76.3 / 52.0 | 72.8 / 46.8 |
| in2out-vrf / out2in-vrf | the two nodes | 76.6 / 51.5 | 69.9 / 47.7 |
| icmp-echo / icmp-error-out2in / icmp-error-in2out | the two nodes | 68.9 / 72.5 / 91.0 | 64.9 / 73.7 / 89.7 |
| hairpin: the sender / the destination's owner | cgnat-in2out / cgnat-out2in-owner | 85.1 / 47.4 | 77.2 / 45.9 |
| fragments / portless / ttl-pass / bypass / bypass-32 | cgnat-in2out | 44.4 / 32.4 / 25.1 / 42.9 / 73.5 | 40.1 / 29.7 / 24.2 / 42.7 / 73.2 |
| in2out-handoff: a sender / the owner | cgnat-in2out | 29.4 / 75.5 | 28.5 / 68.5 |
| out2in-handoff: a sender / the owner | cgnat-out2in / cgnat-out2in-owner | 27.0 / 47.3 | 28.8 / 45.7 |
| rtt at 1 pps over a minute, microseconds | min / median / p90 / max | 20 / 25 / 27 / 45 | 22 / 26 / 28 / 45 |
| pool-flap: in2out under three pool flaps, the barrier count | cgnat-in2out | 76.2, 17 barriers | 69.2, 17 barriers |
| churn: 1000 mappings up and down five times | elapsed | 14 ms | 14 ms |

The reading:

- The create rows are the lever's: the warm create (every create
  freeing an expired session, four table operations on cold lines)
  from 1510 to 834, the cold create from 912 to 621, the range create
  from 874 to 619. The bihash's bucket word, bucket lock and key-value
  page per operation are gone; what remains on the warm row is the
  expired session's own lines, the list neighbours and the new
  session's writes, with the four slots and the neighbours asked for
  together ahead of the work (`cgnat_lru_expired`,
  `cgnat_session_prefetch_free`).
- Every hit row is lower by 5 to 10 percent: one line per lookup
  instead of a bucket and a page, the hash the same crc32c.
- The first build of the tables left the pages to their first touch,
  as the bihash arena does, and the cold create read 1180 against the
  bihash's 912 while the warm row already read 845: a cold run's first
  touches land on every page of a table whose home slots the hash
  scatters, and each was a page fault on the create row. The tables
  are written at init now, under the pool change's barrier (64 MB a
  table at a million sessions of capacity), with transparent huge
  pages asked for; the cold row went to 621.
- Nothing else moved: rtt one population, the barrier count the same
  across the pool flaps (the remake runs inside the barrier the pool
  change already takes), the churn the same, the pass rows within
  their noise.

The hardware rows (the budget's at most 1000 for the create, cold and
with a million sessions held) are the release cycle's; on the dev box
the warm row moved by 45 percent and the cold by 32.

## The rig's own lesson (2026-11-23)

The first 1.1 runs read the hairpin owner at 5000 to 15000 clocks a
packet with its frame queue overflowing, and the far-socket owner at
3000. perf on the owner's thread showed it in epoll_wait: a worker
whose pg-input has no enabled stream has no polling input node, so
VPP's unix-epoll-input lets it sleep between the frames its queue
receives, and the wake lands in the first node dispatched after it.
A deployed worker always polls its NIC. The rig now keeps a worker
that receives handoffs and sends nothing polling with one packet a
second to the box's own address (`keep_awake` in cgnat-baseline.sh);
the figures above are with it. The 1.0 handoff rows never met the
case because every worker sent.

## The dev box, the first run

The dev workstation's first run (one thread, 2 s samples) found the
defects the rig exists for, each fixed before the hardware runs: the
session tables keyed the outside port in host order while the packet
carried it in wire order, so every inbound packet missed; the sweep
walked an empty list from an index of all ones; the churn command ran
under the CLI barrier (as every CLI command does unless marked mp
safe), so the owners could not drain until the command's deadline; the
API handlers would have run under the API framework's barrier for the
same reason, which would have put a barrier under every mapping call
without the plugin counting it. The 1.1 debug run with four workers
caught the owner copy's arc next (above).

## A pool's memory (osvbng ADR 0138), 2026-12-25

On a DL360 Gen10 (Xeon Gold 5120, 2.2 GHz), the pool made by the CLI:

| `max_sessions` | before | after |
| - | - | - |
| 1 million | made, from VPP's 4 GB heap | 0.17 s, 0.4 GB of its own |
| 8 million | made, 1.2 GB of the heap | 1.0 s, 2.7 GB of its own |
| 40 million | VPP aborts | 5.8 s, 17 GB of its own |
| 400 million | not tried | refused: 147 GB needed, 146 GB there |

VPP's heap did not move while 6.5 million sessions were opened, where it had
grown by 0.7 GB.

With a ConnectX-5, 61,440 IPoE subscribers and eight workers (osvbng
`tests/hw/qualify.py run nat`), 128 byte frames, none lost: 10.2 million packets
a second from subscribers with 430,080 sessions and with 10,014,720, and 12.2
and 12.0 million to them. 7 million sessions a second opened. A pool of 10
million sessions emptied and made again in 1.7 s.

Against the build before, 3,840 subscribers and 142,080 sessions, millions of
packets a second: one worker 3.75 up and 6.05 down with both; eight workers
12.38 and 16.34 against 12.66 and 16.79, where a rate limit each, which has
nothing of this plugin, read 16.44 and 21.41 against 16.85 and 21.73 in the same
two runs.

## A pool that sizes itself (osvbng ADR 0139), 2026-12-25

VPP in a container of 8 GB, four workers, a pool of a /20, resident memory:

| | sessions made for | time | memory |
| - | - | - | - |
| no pool | - | - | 98 MB, 63 MB of VPP's heap, where it was 249 |
| `max_sessions` 0 | 3,933,456 | 0.30 s | 1.4 GB |
| `max_sessions` 40 million | 16,205,333, and the log says so | 1.0 s | 5.5 GB |
| the pool deleted | - | - | 120 MB |

A pool of a /28 under traffic, 37,000 sessions, given a second prefix: 37,000
sessions, none made again. The same two prefixes in the other order: no barrier.
